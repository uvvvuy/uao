"""The tool gateway: the only path from an agent to a tool effect.

Scope, stated plainly (audit M-01 on 0.10.21): the guarantee is a
process boundary in separate-kernel mode, where handlers live in
the kernel process and no caller process holds them.  In-process
(dev/simulated) the registered handler is wrapped so a direct call
outside gateway dispatch is refused and audited, but that is
detection/refusal against accidental or naive direct invocation,
not a security boundary against arbitrary code running in the
same process (which can introspect closures and tokens).
"""

from __future__ import annotations

import inspect
import types
import math
import threading
import uuid
from contextvars import ContextVar
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .canonical import digest, redact, scrub_text, scrub_value
from .errors import (
    ApprovalError,
    HandlerError,
    KnownFailure,
    IdempotencyConflict,
    PolicyDenied,
    UnknownOutcomeBlocked,
    UnknownOutcomeError,
    ValidationError,
)
from .models import ContextPack, Identity, utcnow
from .registry import CapabilityRegistry
from .security import (
    ApprovalStore, AuditLog, DelegationAuthority, DelegationGrant,
    PolicyEngine,
)

Handler = Callable[[dict[str, Any]], dict[str, Any]]

_CURRENT_ACTOR: ContextVar[Identity | None] = ContextVar(
    "uao_gateway_actor", default=None
)

# M-01 (0.10.22): (gateway token, operation_key) pairs whose
# handler dispatch is currently on this context's stack.  A
# registered handler wrapper runs only while its own pair is
# present -- per operation, so a handler running under dispatch
# cannot directly invoke a sibling operation's handler either;
# the gateway sets the pair around dispatch (execute and the
# reconciliation probe paths) and nowhere else.  In-process
# this refuses and audits a direct call reached through the
# mangled handler table; it is not a boundary against
# same-process code.
_DISPATCH_TOKENS: ContextVar[frozenset] = ContextVar(
    "uao_gateway_dispatch_tokens", default=frozenset()
)


def current_gateway_actor() -> Identity | None:
    """Authenticated actor for the handler currently running, if any.

    Set by the gateway around handler dispatch only.  Handlers must treat
    identity fields inside ``arguments`` as untrusted data, never authority.
    """
    return _CURRENT_ACTOR.get()


def _call_handler(handler: Handler, arguments: dict[str, Any],
                  *, resource: str) -> dict[str, Any]:
    """Dispatch with the kernel-derived resource (Q4/R7).

    Handlers that declare ``resource`` receive exactly the resource
    policy authorised; legacy one-argument handlers keep working.
    """
    try:
        parameters = inspect.signature(handler).parameters
    except (TypeError, ValueError):
        parameters = {}
    if "resource" in parameters or any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in parameters.values()):
        return handler(arguments, resource=resource)
    return handler(arguments)


class _WaitForAttempt(Exception):
    """Internal: a duplicate call must wait for the in-flight attempt."""


@dataclass
class ToolCallAttempt:
    id: str
    actor: str
    operation_key: str
    resource: str
    action_digest: str
    idempotency_key: str
    status: str = "prepared"  # prepared|running|succeeded|failed|unknown_outcome|reconciled
    result: dict[str, Any] | None = None
    error: str | None = None
    policy_decision_id: str | None = None
    approval_id: str | None = None
    action_fingerprint: str = ""
    # Round 5 (P3): kernel-stamped plan-task binding.  Set only
    # by kernel_host after it verified the execute against the
    # saved plan definition; empty for non-plan executes.  An
    # attempt proves only the task named here.
    plan_id: str = ""
    task_id: str = ""
    task_phase: str = ""
    arguments_digest: str = ""
    # Directive 7 I-USE: the grant/session this attempt ran
    # under and the kernel-derived cost, stamped by the
    # kernel (never carrier-named) so the external verifier
    # can re-derive the use chain from the export alone.
    grant_id: str = ""
    session_id: str = ""
    budget_cost: int = 1
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)


@dataclass
class ReconciliationCase:
    id: str
    attempt_id: str
    status: str = "open"  # open | resolved_succeeded | resolved_failed
    owner: str = "operator"
    evidence_refs: tuple[str, ...] = ()
    resolution: str | None = None
    opened_at: datetime = field(default_factory=utcnow)
    due_at: datetime = field(default_factory=lambda: utcnow() + timedelta(hours=4))
    resolved_at: datetime | None = None


@dataclass(frozen=True)
class Evidence:
    """Typed reconciliation evidence (H3).  Free text is not evidence.

    kind: probe | external_receipt | human_attestation.  Only a probe
    executed by the kernel itself, or a signed human attestation
    envelope from an enrolled principal != original actor, can close it.
    """

    kind: str
    ref: str = ""
    result: dict[str, Any] | None = None
    # human_attestation carries a signed envelope only; a caller-held
    # principal object is never evidence (R1/R4).
    envelope: dict[str, Any] | None = None


@dataclass(frozen=True)
class GatewayResult:
    attempt_id: str
    status: str
    result: dict[str, Any]
    replayed: bool = False
    policy_decision_id: str | None = None
    approval_id: str | None = None


@dataclass
class _PreparedCall:
    """A reserved call: policy, grant budget, approval and
    idempotency are already committed; only dispatch remains.
    Batch reservation (scale directive) prepares many calls in
    one store transaction, then dispatches them concurrently;
    no effect can happen before its reservation commits."""
    attempt: ToolCallAttempt
    handler: Handler
    arguments: dict[str, Any]
    resource: str
    actor: Identity
    component: Any
    operation_id: str
    decision: Any
    approval_id: str | None
    scoped_key: str


@dataclass
class _CallOutcome:
    prepared: _PreparedCall
    status: str
    audit_event: str
    audit_payload: dict[str, Any]
    result: dict[str, Any] | None = None
    error: str | None = None
    case: ReconciliationCase | None = None
    raise_error: BaseException | None = None


class ToolGateway:
    def __init__(
        self,
        registry: CapabilityRegistry,
        *,
        policy: PolicyEngine | None = None,
        approvals: ApprovalStore | None = None,
        audit: AuditLog | None = None,
        store: Any | None = None,
        authority: DelegationAuthority | None = None,
        principals: Any | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy or PolicyEngine()
        self._store = store
        if store is not None:
            if getattr(registry, "_store", None) is not store:
                raise ValidationError("registry must use the same durable store as the gateway")
            if approvals is not None and getattr(approvals, "_store", None) is not store:
                raise ValidationError("approval store must use the same durable store as the gateway")
            if audit is not None and getattr(audit, "_store", None) is not store:
                raise ValidationError("audit log must use the same durable store as the gateway")
            if authority is not None and getattr(authority, "_store", None) is not store:
                raise ValidationError("delegation authority must use the same durable store as the gateway")
            if principals is not None and getattr(principals, "_store", None) is not store:
                raise ValidationError("principal registry must use the same durable store as the gateway")
        # One trust root (Q2): the gateway consults only its own
        # authority/principal registry -- the kernel's, when built by
        # Kernel -- never a process-global ledger or a caller's object.
        if principals is None:
            from .kernel.principals import PrincipalRegistry
            principals = PrincipalRegistry(store=store)
        self.principals = principals
        self.authority = authority or DelegationAuthority(store)
        self.approvals = approvals or ApprovalStore(
            store, principals=self.principals)
        if getattr(self.approvals, "principals", None) is None:
            self.approvals.bind_principals(self.principals)
        self.audit = audit or AuditLog(store)
        # Handler table in a closure (Q5/R8): the gateway exposes only
        # a MappingProxyType view.  Every register/replace/remove goes
        # through the closure functions, writes an audit event, and
        # updates the table fingerprint checked before each execute.
        # Registered handlers are wrapped (M-01): a direct call
        # outside this gateway's dispatch scope is refused and
        # audited.  In-process this is detection/refusal, not a
        # boundary against same-process code -- the boundary is the
        # kernel process (kernel/server.py).
        self.__dispatch_token = object()
        _handler_table: dict[str, Handler] = {}
        # Round 6: fingerprint is maintained incrementally
        # (XOR of per-entry hashes); recomputing it over every
        # handler on every execute was O(handlers) per call.
        _handler_entries: dict[str, int] = {}
        _fingerprint = {"value": 0}

        def _set_handler(operation_key: str, handler: Handler) -> bool:
            replaced = operation_key in _handler_table
            if replaced:
                _fingerprint["value"] ^= _handler_entries[operation_key]
            entry = self._handler_entry_hash(operation_key, handler)
            _handler_table[operation_key] = handler
            _handler_entries[operation_key] = entry
            _fingerprint["value"] ^= entry
            return replaced

        def _remove_handler(operation_key: str) -> bool:
            existed = _handler_table.pop(operation_key, None) is not None
            if existed:
                _fingerprint["value"] ^= _handler_entries.pop(
                    operation_key)
            return existed

        self.__handlers = types.MappingProxyType(_handler_table)
        self.__set_handler = _set_handler
        self.__remove_handler = _remove_handler
        self.__handler_fingerprint = _fingerprint
        self.__handler_entries = _handler_entries
        self._active_attempts: set[str] = set()
        self._prepare_lock = threading.RLock()
        # Ledger lock (round-6 sibling door): every gateway audit
        # append and in-memory ledger mutation happens under it,
        # and prepare_many / reservation hold it across their
        # snapshot-rollback window.  A concurrent execute()
        # finishing mid-batch therefore waits to record its
        # outcome instead of appending after the batch snapshot
        # and being truncated away by the batch rollback.
        # Handlers never run under it: dispatch releases it with
        # the prepare lock, and _finish_attempt re-acquires it.
        self._ledger_lock = threading.RLock()
        self._condition = threading.Condition()
        self.attempts: dict[str, ToolCallAttempt] = {}
        # L-07: suppressed secondary failures are counted and
        # named, never silently swallowed.
        self.suppressed_error_count = 0
        self.last_suppressed_error = ""
        self.reconciliation_cases: dict[str, ReconciliationCase] = {}
        self._idempotency: dict[str, str] = {}  # scoped key -> attempt id
        if store is not None:
            for scoped_key, attempt in store.load_attempts():
                self.attempts[attempt.id] = attempt
                self._active_attempts.add(attempt.id)
                self._idempotency[scoped_key] = attempt.id
            for case in store.load_cases():
                self.reconciliation_cases[case.id] = case
            self._recover_interrupted_attempts()

    def close(self) -> None:
        if self._store is not None:
            self._store.close()

    @staticmethod
    def scoped_idempotency_key(actor_id: str, operation_key: str, idempotency_key: str) -> str:
        return f"{actor_id}|{operation_key}|{idempotency_key}"

    def has_attempt(self, *, actor_id: str, operation_key: str, idempotency_key: str) -> bool:
        return (
            self.scoped_idempotency_key(actor_id, operation_key, idempotency_key)
            in self._idempotency
        )

    def _recover_interrupted_attempts(self) -> None:
        """Fail closed after a crash: never re-dispatch an interrupted effect.

        The writable store holds an exclusive lock, so a prepared/running
        attempt seen at open time belongs to a dead process.  Its effect
        may or may not have happened; only reconciliation with evidence
        can resolve it.
        """
        assert self._store is not None
        interrupted = [
            attempt
            for attempt in self.attempts.values()
            if attempt.status in {"prepared", "running"}
        ]
        if not interrupted:
            return
        # Reverse maps built once: scanning idempotency/cases
        # per interrupted attempt made kill recovery O(n^2)
        # (100k attempts at S3, round 6).
        scoped_by_attempt = {
            value: key for key, value in self._idempotency.items()}
        open_case_by_attempt = {
            case.attempt_id: case
            for case in self.reconciliation_cases.values()
            if case.status == "open"}
        with self._store.transaction():
            for attempt in interrupted:
                attempt.status = "unknown_outcome"
                attempt.error = attempt.error or "process interrupted before outcome was recorded"
                attempt.updated_at = utcnow()
                scoped_key = scoped_by_attempt[attempt.id]
                self._store.save_attempt(attempt, scoped_key)
                case = open_case_by_attempt.get(attempt.id)
                if case is None:
                    case = ReconciliationCase(
                        id=f"recon-{uuid.uuid4().hex[:16]}", attempt_id=attempt.id
                    )
                    self._store.save_case(case)
                    self.reconciliation_cases[case.id] = case
                    open_case_by_attempt[attempt.id] = case
                self.audit.append(
                    "tool_call.recovered_unknown_outcome",
                    actor="system",
                    subject=attempt.operation_key,
                    payload={
                        "attempt_id": attempt.id,
                        "reconciliation_case_id": case.id,
                    },
                )

    @staticmethod
    def _handler_entry_hash(operation_key: str, handler: Any) -> int:
        import hashlib
        hasher = hashlib.sha256()
        hasher.update(operation_key.encode())
        hasher.update(b"\0")
        hasher.update(str(id(handler)).encode())
        hasher.update(b"\0")
        hasher.update(
            f"{getattr(handler, '__module__', type(handler).__module__)}."
            f"{getattr(handler, '__qualname__', type(handler).__qualname__)}"
            .encode())
        return int.from_bytes(hasher.digest(), "big")

    def _check_handler_table(
            self, operation_key: str | None = None) -> None:
        """Refuse execution if the handler table changed without an
        audited register/replace/remove (Q5/R8 detection).

        With an operation_key, only that entry is re-hashed: a
        directly replaced/removed/added handler for the operation
        being executed is refused; a rogue entry for another
        operation is refused when that operation executes.  The
        full-table XOR check runs for batch preparation."""
        if operation_key is not None:
            handler = self.__handlers.get(operation_key)
            expected = self.__handler_entries.get(operation_key)
            actual = (self._handler_entry_hash(operation_key, handler)
                      if handler is not None else None)
            if actual == expected:
                return
            with self._ledger_lock:
                self.audit.append(
                    "tool_call.handler_table_tampered", actor="system",
                    subject="handlers",
                    payload={"operation": operation_key})
            raise PolicyDenied(
                "handler table changed without an audited registration; "
                "refusing to execute")
        current = 0
        for key, handler in self.__handlers.items():
            current ^= self._handler_entry_hash(key, handler)
        if current != self.__handler_fingerprint["value"]:
            with self._ledger_lock:
                self.audit.append(
                    "tool_call.handler_table_tampered", actor="system",
                    subject="handlers",
                    payload={"expected": self.__handler_fingerprint["value"],
                             "actual": current})
            raise PolicyDenied(
                "handler table changed without an audited registration; "
                "refusing to execute")

    @contextmanager
    def _dispatch_scope(self, operation_key: str) -> Any:
        """Mark one operation as dispatching on this context.

        Set around handler invocation only (execute dispatch and
        the reconciliation probe paths); the wrapper installed at
        registration refuses any call made without its own
        (gateway, operation) pair present.
        """
        reset = _DISPATCH_TOKENS.set(
            _DISPATCH_TOKENS.get()
            | {(self.__dispatch_token, operation_key)})
        try:
            yield
        finally:
            _DISPATCH_TOKENS.reset(reset)

    def _wrap_handler(self, operation_key: str,
                      handler: Handler) -> Handler:
        """Wrap a handler so only gateway dispatch can invoke it.

        Reaching the wrapper through the name-mangled handler
        table and calling it directly (audit M-01) is refused
        before any effect and recorded in the audit chain when
        the audit log is writable; a failing audit write is
        counted as a suppressed error, never a reason to let
        the direct call through.
        """
        token = self.__dispatch_token
        try:
            parameters = inspect.signature(handler).parameters
        except (TypeError, ValueError):
            parameters = {}
        accepts_resource = "resource" in parameters or any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in parameters.values())

        def guarded(*args: Any, **kwargs: Any) -> dict[str, Any]:
            # HIGH-01 (0.10.38): accept every call shape so the
            # refusal + audit happen before argument binding;
            # a kwargs call used to die in TypeError pre-guard
            # with no audit event, falsifying the documented
            # "refused and recorded" claim for that shape.
            if (token, operation_key) not in _DISPATCH_TOKENS.get():
                candidate = args[0] if args else kwargs.get("arguments")
                try:
                    arguments_digest = (
                        digest(candidate)
                        if isinstance(candidate, dict) else None)
                except Exception:  # silent-ok: digest is audit detail only
                    arguments_digest = None
                try:
                    with self._ledger_lock:
                        self.audit.append(
                            "tool_call.direct_handler_call_refused",
                            actor="system", subject=operation_key,
                            payload={
                                "operation_key": operation_key,
                                "arguments_digest": arguments_digest,
                                "reason": "handler invoked outside "
                                          "gateway dispatch",
                            })
                except Exception as suppressed:
                    # L-07: refusal stands; the failed audit
                    # write is counted and named, not swallowed.
                    self.suppressed_error_count += 1
                    self.last_suppressed_error = (
                        "direct-handler refusal audit failed: "
                        f"{type(suppressed).__name__}: {suppressed}")
                raise PolicyDenied(
                    f"direct handler call refused for "
                    f"{operation_key}: handlers run only inside "
                    "gateway dispatch (no effect outside the "
                    "gateway)")
            arguments = args[0] if args else kwargs.pop("arguments", None)
            resource = kwargs.pop("resource", None)
            if len(args) > 1 or kwargs or not isinstance(arguments, dict):
                raise TypeError(
                    "handler takes one arguments dict and an "
                    "optional resource keyword")
            if accepts_resource:
                return handler(arguments, resource=resource)
            return handler(arguments)

        # Preserve the handler identity bound into action digests
        # and the table fingerprint; deliberately no __wrapped__.
        # That is not a boundary: closure introspection in this
        # process reaches the raw handler, as declared -- the
        # boundary is the separate kernel process.
        guarded.__module__ = getattr(
            handler, "__module__", type(handler).__module__)
        guarded.__qualname__ = getattr(
            handler, "__qualname__", type(handler).__qualname__)
        guarded.__name__ = getattr(
            handler, "__name__", type(handler).__name__)
        return guarded

    def register_handler(self, operation_key: str, handler: Handler) -> None:
        """Register trusted local code. Inbox manifests never reach this method.

        Kernel-process only: clients never pass callables (Q5).  Every
        registration and replacement writes an audit event.
        """
        component_id, _, operation_id = operation_key.partition(":")
        component = self.registry.get(component_id)
        if component is None or component.operation(operation_id) is None:
            raise ValidationError(f"handler for unknown operation: {operation_key}")
        if not callable(handler):
            raise ValidationError("handler must be callable")
        from .models import LifecycleState
        if component.state is not LifecycleState.ENABLED:
            raise ValidationError(
                f"handler registration requires ENABLED component, "
                f"{component_id} is {component.state.value}"
            )
        with self._prepare_lock, self._ledger_lock:
            replaced = self.__set_handler(
                operation_key,
                self._wrap_handler(operation_key, handler))
            self.audit.append(
                "tool_call.handler_replaced" if replaced
                else "tool_call.handler_registered",
                actor="system", subject=operation_key,
                payload={"operation_key": operation_key,
                         "handler": f"{getattr(handler, '__module__', type(handler).__module__)}."
                                    f"{getattr(handler, '__qualname__', type(handler).__qualname__)}"},
            )

    def unregister_handler(self, operation_key: str) -> None:
        with self._prepare_lock, self._ledger_lock:
            if self.__remove_handler(operation_key):
                self.audit.append(
                    "tool_call.handler_removed", actor="system",
                    subject=operation_key,
                    payload={"operation_key": operation_key})

    @staticmethod
    def compute_action_digest(
        *,
        actor: Identity,
        context: ContextPack,
        component_id: str,
        component_version: str,
        operation_id: str,
        resource: str,
        arguments: dict[str, Any],
        idempotency_key: str,
        manifest_digest: str | None = None,
        operation_definition: dict[str, Any] | None = None,
        handler_identity: str | None = None,
        policy_version: str | None = None,
    ) -> str:
        """Digest over the *real* argument values.

        Redacting before digesting (the old behaviour) made every
        password/token interchangeable after approval.  Only this
        digest is stored/audited; the values themselves never are.
        Callers that can supply manifest/operation/handler/policy
        binding should: it is included whenever provided.

        Self-audit 0.10.1: the preimage carries
        ``arguments_digest`` (the digest of the real values),
        not the values themselves, so the external verifier can
        recompute this digest from the export alone and a forged
        argument set cannot keep the human-signed action_digest.
        Approvals minted against the pre-0.10.1 preimage fail
        closed at consume time (digest mismatch), never silently.
        """
        payload: dict[str, Any] = {
            "actor": actor.id,
            "tenant_id": actor.tenant_id,
            "deployment_id": actor.deployment_id,
            "context_digest": context.context_digest,
            "component_id": component_id,
            "component_version": component_version,
            "operation_id": operation_id,
            "resource": resource,
            "arguments_digest": digest(arguments),
            "idempotency_key": idempotency_key,
        }
        if manifest_digest is not None:
            payload["manifest_digest"] = manifest_digest
        if operation_definition is not None:
            payload["operation_definition"] = operation_definition
        if handler_identity is not None:
            payload["handler_identity"] = handler_identity
        if policy_version is not None:
            payload["policy_version"] = policy_version
        return digest(payload)

    @staticmethod
    def _operation_definition(operation: Any) -> dict[str, Any]:
        """Canonical plain operation terms bound into the digest.

        Plain JSON shapes only (sorted lists, enum values), so
        the external verifier recomputes the exact same
        preimage from the exported intent binding.
        """
        if operation is None:
            return {
                "side_effect": None, "required_scopes": None,
                "approval_required": None, "approval_mode": None,
                "dual_approval_required": None,
                "manifest_side_effect": None,
                "resource_patterns": None, "data_classes": None,
                "reversible": None, "idempotency_required": None,
            }
        return {
            "side_effect": str(getattr(
                operation.side_effect, "value",
                operation.side_effect)),
            "required_scopes": sorted(operation.required_scopes),
            "approval_required": bool(operation.approval_required),
            "approval_mode": operation.approval_mode,
            "dual_approval_required": bool(
                operation.dual_approval_required),
            "manifest_side_effect": operation.manifest_side_effect,
            "resource_patterns": list(operation.resource_patterns),
            "data_classes": list(operation.data_classes),
            "reversible": bool(operation.reversible),
            "idempotency_required": bool(
                operation.idempotency_required),
        }

    @staticmethod
    def _handler_identity(handler: Any) -> str | None:
        if handler is None:
            return None
        return (
            f"{getattr(handler, '__module__', type(handler).__module__)}."
            f"{getattr(handler, '__qualname__', type(handler).__qualname__)}"
        )

    def _action_binding(
        self, *, actor: Identity, context: ContextPack,
        component: Any, operation_id: str,
    ) -> dict[str, Any]:
        """Exportable action-digest preimage fields (0.10.1).

        The external verifier recomputes the digest from these
        plus actor/operation/resource/idempotency/arguments
        digest; nothing secret is included.
        """
        operation = component.operation(operation_id) \
            if component else None
        handler = self.__handlers.get(
            f"{component.id}:{operation_id}") if component else None
        return {
            "tenant_id": actor.tenant_id,
            "deployment_id": actor.deployment_id,
            "context_digest": context.context_digest,
            "component_version": (
                component.version if component else "unknown"),
            "manifest_digest": (
                component.manifest_digest if component else ""),
            "operation_definition":
                self._operation_definition(operation),
            "handler_identity": self._handler_identity(handler),
            "policy_version": getattr(
                self.policy, "policy_version", "uao-policy-0.1"),
        }

    def _enriched_action_digest(
        self, *, actor: Identity, context: ContextPack, component: Any,
        operation_id: str, resource: str, arguments: dict[str, Any],
        idempotency_key: str,
    ) -> str:
        operation = component.operation(operation_id) if component else None
        handler = self.__handlers.get(f"{component.id}:{operation_id}") if component else None
        return self.compute_action_digest(
            actor=actor, context=context,
            component_id=component.id if component else "unknown",
            component_version=component.version if component else "unknown",
            operation_id=operation_id, resource=resource,
            arguments=arguments, idempotency_key=idempotency_key,
            manifest_digest=component.manifest_digest if component else "",
            operation_definition=self._operation_definition(operation),
            handler_identity=self._handler_identity(handler),
            policy_version=getattr(self.policy, "policy_version", "uao-policy-0.1"),
        )

    def action_digest_for(self, *, actor: Identity, context: ContextPack,
                          component_id: str, operation_id: str,
                          resource: str, arguments: dict[str, Any],
                          idempotency_key: str) -> str:
        """The only digest approvals may bind (manifest/handler/policy)."""
        component = self.registry.get(component_id)
        operation = component.operation(operation_id) if component else None
        if operation is not None \
                and operation.resource_template.strip() == "none":
            # T10: the bound resource is "none"; a caller resource
            # can never enter an approval digest for this operation.
            if resource not in (None, "none"):
                raise PolicyDenied(
                    f"resource {resource!r} refused: operation "
                    f"{component_id}:{operation_id} declares "
                    "resource_template 'none' (no resource)")
            resource = "none"
        return self._enriched_action_digest(
            actor=actor, context=context, component=component,
            operation_id=operation_id, resource=resource,
            arguments=arguments, idempotency_key=idempotency_key,
        )

    def execute(self, **kwargs: Any) -> GatewayResult:
        """Thread-safe entry: reservation is serialised, handlers run parallel.

        A concurrent duplicate with the same idempotency key waits for the
        in-flight attempt and then replays its recorded result instead of
        dispatching a second effect.
        """
        self._check_handler_table(
            f"{kwargs.get('component_id', '')}:"
            f"{kwargs.get('operation_id', '')}")
        while True:
            self._prepare_lock.acquire()
            self._ledger_lock.acquire()
            try:
                return self._execute_inner(**kwargs)
            except _WaitForAttempt:  # silent-ok: named best-effort path; failure is judged elsewhere
                pass
            finally:
                if self._ledger_lock._is_owned():  # type: ignore[attr-defined]
                    self._ledger_lock.release()
                if self._prepare_lock._is_owned():  # type: ignore[attr-defined]
                    self._prepare_lock.release()
            with self._condition:
                self._condition.wait(timeout=5.0)

    def _execute_inner(
        self,
        *,
        actor: Identity,
        context: ContextPack,
        grant: DelegationGrant | None = None,
        component_id: str = "",
        operation_id: str = "",
        arguments: dict[str, Any] | None = None,
        resource: str | None = None,
        idempotency_key: str = "",
        grant_id: str | None = None,
        approval_id: str | None = None,
        budget_cost: int = 1,
        plan_id: str = "",
        task_id: str = "",
        task_phase: str = "",
        session_id: str = "",
        _defer_dispatch: bool = False,
    ) -> Any:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise ValidationError("idempotency_key is required")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ValidationError("arguments must be an object")
        # Authority as proof (C2/R3b): only the grant *reference* is
        # taken from the caller; the kernel's own authority resolves
        # it.  A fabricated, mutated, or rogue-authority grant is
        # unknown here and policy denies.
        reference = grant_id or (grant.id if grant is not None else None)
        grant = self.authority.verify(reference) if reference else None
        component = self.registry.get(component_id)
        operation_obj = component.operation(operation_id) if component else None
        # Resource derived from arguments (C3/R7/T10), never merely
        # supplied -- reads included.  An operation without a
        # template is refused here as defence in depth (Operation
        # refuses it at construction); there is no caller-resource
        # fallback.  The explicit "none" template binds resource
        # "none" and the caller must send no resource at all (A12).
        if operation_obj is not None \
                and not operation_obj.resource_template.strip():
            raise PolicyDenied(
                "operation without resource_template is refused; "
                "every operation declares a template or explicit "
                "'none'")
        if operation_obj is not None \
                and operation_obj.resource_template.strip() == "none":
            if resource is not None:
                self.audit.append(
                    "tool_call.denied", actor=actor.id,
                    subject=f"{component_id}:{operation_id}",
                    payload={"reasons": [
                        "resource sent for a 'none' operation"],
                        "operation": f"{component_id}:{operation_id}",
                        "resource": resource,
                        "idempotency_key": idempotency_key,
                        "arguments_digest": digest(arguments),
                        "context_id": context.id,
                        "grant_id": reference or "",
                        "actor_session_ref": session_id,
                        "action_binding": self._action_binding(
                            actor=actor, context=context,
                            component=component,
                            operation_id=operation_id),},
                )
                raise PolicyDenied(
                    f"resource {resource!r} refused: operation "
                    f"{component_id}:{operation_id} declares "
                    "resource_template 'none' (no resource); the "
                    "caller must not send a resource")
            resource = "none"
        elif operation_obj is not None and operation_obj.resource_template:
            try:
                derived = operation_obj.derive_resource(arguments)
            except ValidationError as exc:
                self.audit.append(
                    "tool_call.denied", actor=actor.id,
                    subject=f"{component_id}:{operation_id}",
                    payload={"reasons": [str(exc)],
                        "operation": f"{component_id}:{operation_id}",
                        "resource": resource,
                        "idempotency_key": idempotency_key,
                        "arguments_digest": digest(arguments),
                        "context_id": context.id,
                        "grant_id": reference or "",
                        "actor_session_ref": session_id,
                        "action_binding": self._action_binding(
                            actor=actor, context=context,
                            component=component,
                            operation_id=operation_id),},
                )
                raise PolicyDenied(str(exc)) from None
            if resource is not None and derived is not None:
                from .models import _normalise_resource_path
                if _normalise_resource_path(resource) != derived:
                    self.audit.append(
                        "tool_call.denied", actor=actor.id,
                        subject=f"{component_id}:{operation_id}",
                        payload={"reasons": ["resource does not match arguments"],
                        "operation": f"{component_id}:{operation_id}",
                        "resource": resource,
                        "idempotency_key": idempotency_key,
                        "arguments_digest": digest(arguments),
                        "context_id": context.id,
                        "grant_id": reference or "",
                        "actor_session_ref": session_id,
                        "action_binding": self._action_binding(
                            actor=actor, context=context,
                            component=component,
                            operation_id=operation_id),},
                    )
                    raise PolicyDenied("resource does not match arguments")
            resource = derived
        if not isinstance(resource, str) or not resource.strip():
            raise ValidationError("resource is required")
        # Declared input schema + safety envelope are enforced at
        # execution time, not only at inbox test time (M6/P8).
        if operation_obj is not None and operation_obj.input_schema:
            from .schema_validation import schema_errors
            errors = schema_errors(arguments, operation_obj.input_schema)
            if errors:
                self.audit.append(
                    "tool_call.denied", actor=actor.id,
                    subject=f"{component_id}:{operation_id}",
                    payload={"reasons": [f"input_schema: {e}" for e in errors],
                        "operation": f"{component_id}:{operation_id}",
                        "resource": resource,
                        "idempotency_key": idempotency_key,
                        "arguments_digest": digest(arguments),
                        "context_id": context.id,
                        "grant_id": reference or "",
                        "actor_session_ref": session_id,
                        "action_binding": self._action_binding(
                            actor=actor, context=context,
                            component=component,
                            operation_id=operation_id),},
                )
                raise PolicyDenied("arguments violate input_schema: " + "; ".join(errors))
        if operation_obj is not None and operation_obj.safety_envelope:
            # The constrained field is mandatory and numeric (Q11/R7):
            # a string, a missing field, or a non-finite value is a
            # refusal, never a skipped check approval could override.
            for field_name, bounds in operation_obj.safety_envelope.items():
                value = arguments.get(field_name)
                if isinstance(value, bool) \
                        or not isinstance(value, (int, float)) \
                        or not math.isfinite(float(value)):
                    raise PolicyDenied(
                        f"safety_envelope: {field_name} must be a finite "
                        "number")
                if isinstance(bounds, dict):
                    if "min" in bounds and value < bounds["min"]:
                        raise PolicyDenied(f"safety_envelope: {field_name} below minimum")
                    if "max" in bounds and value > bounds["max"]:
                        raise PolicyDenied(f"safety_envelope: {field_name} above maximum")
        # Key rotation cannot bypass an open unknown outcome (H4),
        # and neither can a trivial argument edit (audit M-03 on
        # 0.10.11: "hi " / "HI" executed beside an open unknown
        # outcome on the same resource).  The block is at
        # resource+operation level -- any actor, any arguments,
        # any idempotency key -- until reconciliation closes the
        # unknown outcome.  Declared trade-off: a legitimate
        # distinct call to the same resource+operation also waits
        # for reconciliation; fail-closed beats a near-duplicate
        # external effect nobody approved with knowledge of the
        # open unknown outcome.
        fingerprint = digest({
            "actor": actor.id, "component": component_id,
            "operation": operation_id, "resource": resource,
            "arguments_digest": digest(arguments),
        })
        for other in self.attempts.values():
            if other.status == "unknown_outcome" and \
                    other.operation_key == f"{component_id}:{operation_id}" and \
                    other.resource == resource:
                raise UnknownOutcomeBlocked(
                    "an open unknown outcome exists for this "
                    "resource+operation; reconcile before any new "
                    "call to it, whatever the arguments or key"
                )
        component_version = component.version if component else "unknown"
        operation_key = f"{component_id}:{operation_id}"
        basic_digest = self.compute_action_digest(
            actor=actor,
            context=context,
            component_id=component_id,
            component_version=component_version,
            operation_id=operation_id,
            resource=resource,
            arguments=arguments,
            idempotency_key=idempotency_key,
        )
        enriched_digest = self._enriched_action_digest(
            actor=actor, context=context, component=component,
            operation_id=operation_id, resource=resource,
            arguments=arguments, idempotency_key=idempotency_key,
        ) if component is not None else basic_digest
        # Only the manifest/handler/policy-bound digest is accepted
        # (M1): approvals minted against a weaker digest never execute.
        action_digest = enriched_digest
        scoped_key = self.scoped_idempotency_key(actor.id, operation_key, idempotency_key)
        previous_id = self._idempotency.get(scoped_key)
        if previous_id is not None:
            previous = self.attempts[previous_id]
            if previous.action_digest != enriched_digest:
                raise IdempotencyConflict(
                    "idempotency key was already used for a different action"
                )
            action_digest = previous.action_digest
            if previous.status == "unknown_outcome":
                raise UnknownOutcomeBlocked(
                    "previous attempt has unknown outcome; reconcile before any retry"
                )
            if previous.status == "reconciled_failed":
                raise IdempotencyConflict(
                    "attempt was reconciled as failed; it never replays a result"
                )
            if previous.status in {"succeeded", "reconciled", "reconciled_succeeded"} and previous.result is not None:
                # Result integrity (M2): replayed result must match the
                # digest recorded in the audit chain at completion.
                recorded = None
                for event in self.audit.events:
                    if event.event_type in {"tool_call.succeeded", "tool_call.reconciled"} \
                            and event.payload.get("attempt_id") == previous.id \
                            and event.payload.get("result_digest"):
                        recorded = event.payload["result_digest"]
                if recorded is not None and digest(previous.result) != recorded:
                    self.audit.append(
                        "tool_call.replay_denied", actor=actor.id,
                        subject=operation_key,
                        payload={"attempt_id": previous.id,
                                 "reasons": ["state tampered: result digest mismatch"]},
                    )
                    raise PolicyDenied("state tampered: recorded result digest mismatch")
                # Replay is not a policy bypass: component, context,
                # grant and every ancestor are rechecked now.  Only
                # call/budget exhaustion (which the original call itself
                # may have caused) does not block returning its result.
                replay_decision = self.policy.decide(
                    registry=self.registry, actor=actor, context=context,
                    grant=grant, authority=self.authority,
                    component_id=component_id,
                    operation_id=operation_id, resource=resource,
                    arguments=arguments, budget_cost=budget_cost,
                )
                budget_only = replay_decision.effect == "deny" and all(
                    "exhausted" in reason for reason in replay_decision.reasons
                )
                if replay_decision.effect == "deny" and not budget_only:
                    self.audit.append(
                        "tool_call.replay_denied", actor=actor.id,
                        subject=operation_key,
                        payload={"attempt_id": previous.id,
                                 "reasons": list(replay_decision.reasons)},
                    )
                    raise PolicyDenied("; ".join(replay_decision.reasons))
                if (
                    replay_decision.effect == "require_approval"
                    and not previous.approval_id
                ):
                    raise PolicyDenied(
                        "operation now requires approval; replay refused"
                    )
                if operation_key not in self.__handlers:
                    raise PolicyDenied("no registered handler for operation")
                self.audit.append(
                    "tool_call.replayed",
                    actor=actor.id,
                    subject=operation_key,
                    payload={"attempt_id": previous.id, "action_digest": action_digest},
                )
                return GatewayResult(
                    attempt_id=previous.id,
                    status=previous.status,
                    result=dict(previous.result),
                    replayed=True,
                    policy_decision_id=previous.policy_decision_id,
                    approval_id=previous.approval_id,
                )
            if previous.status in {"prepared", "running"}:
                if previous.id not in self._active_attempts:
                    # No live handler owns it (finish failed / crash in
                    # this process): never hang a duplicate forever and
                    # never re-dispatch.
                    raise UnknownOutcomeBlocked(
                        "previous attempt is not actively running; "
                        "reconcile before any retry"
                    )
                raise _WaitForAttempt()
            if previous.status == "failed":
                raise IdempotencyConflict(
                    "previous attempt failed; use a new idempotency key for a new attempt"
                )

        decision = self.policy.decide(
            registry=self.registry,
            actor=actor,
            context=context,
            grant=grant,
            authority=self.authority,
            component_id=component_id,
            operation_id=operation_id,
            resource=resource,
            arguments=arguments,
            budget_cost=budget_cost,
        )
        if decision.effect == "deny":
            self.audit.append(
                "tool_call.denied",
                actor=actor.id,
                subject=operation_key,
                payload={
                    "reasons": list(decision.reasons),
                    "action_digest": action_digest,
                    "policy_decision_id": decision.id,
                    "operation": operation_key,
                    "resource": resource,
                    "idempotency_key": idempotency_key,
                    "arguments_digest": digest(arguments),
                    "context_id": context.id,
                    "grant_id": reference or "",
                    "actor_session_ref": session_id,
                    "action_binding": self._action_binding(
                        actor=actor, context=context,
                        component=component,
                        operation_id=operation_id),
                },
            )
            raise PolicyDenied("; ".join(decision.reasons))
        handler = self.__handlers.get(operation_key)
        if handler is None:
            self.audit.append(
                "tool_call.denied",
                actor=actor.id,
                subject=operation_key,
                payload={"reasons": ["no registered handler"],
                    "action_digest": action_digest,
                    "operation": operation_key,
                    "resource": resource,
                    "idempotency_key": idempotency_key,
                    "arguments_digest": digest(arguments),
                    "context_id": context.id,
                    "grant_id": reference or "",
                    "actor_session_ref": session_id,
                    "action_binding": self._action_binding(
                        actor=actor, context=context,
                        component=component,
                        operation_id=operation_id),},
            )
            raise PolicyDenied("no registered handler for operation")
        if decision.effect == "require_approval" and not approval_id:
            self.audit.append(
                "tool_call.approval_required",
                actor=actor.id,
                subject=operation_key,
                payload={"action_digest": action_digest,
                    "policy_decision_id": decision.id,
                    "operation": operation_key,
                    "resource": resource,
                    "idempotency_key": idempotency_key,
                    "arguments_digest": digest(arguments),
                    "context_id": context.id,
                    "grant_id": reference or "",
                    "actor_session_ref": session_id,
                    "action_binding": self._action_binding(
                        actor=actor, context=context,
                        component=component,
                        operation_id=operation_id),},
            )
            raise ApprovalError("approval required for action_digest " + action_digest)

        assert grant is not None  # policy already denied a missing grant
        attempt = ToolCallAttempt(
            id=f"attempt-{uuid.uuid4().hex[:16]}",
            actor=actor.id,
            operation_key=operation_key,
            resource=resource,
            action_digest=action_digest,
            idempotency_key=idempotency_key,
            status="running",
            policy_decision_id=decision.id,
            approval_id=approval_id,
            action_fingerprint=fingerprint,
            plan_id=plan_id,
            task_id=task_id,
            task_phase=task_phase,
            arguments_digest=digest(arguments),
            grant_id=grant.id if grant is not None else "",
            session_id=session_id,
            budget_cost=budget_cost,
        )
        # Reserve intent, idempotency, approval consumption, grant call
        # budget, and the audit event atomically before any effect.  If
        # the process dies after this commit, restart recovery marks the
        # attempt unknown_outcome instead of dispatching it again.
        approval_snapshot = None
        if approval_id and approval_id in self.approvals.approvals:
            existing_approval = self.approvals.approvals[approval_id]
            approval_snapshot = (existing_approval.status, existing_approval.consumed_at)
        chain = self.authority.chain(grant.id) or [grant]
        grant_state_before = self.authority.snapshot_states(chain)
        audit_len_before = len(self.audit.events)
        try:
            with self._store.transaction() if self._store is not None else nullcontext():
                if decision.effect == "require_approval":
                    assert approval_id is not None
                    operation = component.operation(operation_id) if component else None
                    self.approvals.consume(
                        approval_id, action_digest=action_digest,
                        required_approvals=(
                            2 if operation is not None
                            and operation.dual_approval_required else None
                        ),
                    )
                if self._store is not None:
                    self._store.insert_attempt(attempt, scoped_key)
                self.attempts[attempt.id] = attempt
                self._active_attempts.add(attempt.id)
                self._idempotency[scoped_key] = attempt.id
                # Charge the grant and every ancestor in the kernel
                # ledger: children in aggregate can never consume
                # more than the parent (Q3/R5).
                self.authority.charge(chain, budget_cost)
                self.audit.append(
                    "tool_call.intent_recorded",
                    actor=actor.id,
                    subject=operation_key,
                    payload={
                        "attempt_id": attempt.id,
                        "action_digest": action_digest,
                        "resource": resource,
                        "arguments": redact(arguments),
                        "policy_decision_id": decision.id,
                        "approval_id": approval_id,
                        # I-USE: kernel-stamped use chain.
                        "operation": operation_key,
                        "grant_id": attempt.grant_id,
                        "actor_session_ref": attempt.session_id,
                        "context_id": context.id,
                        "plan_id": plan_id, "task_id": task_id,
                        "task_phase": task_phase,
                        "budget_cost": budget_cost,
                        # Self-audit 0.10.1: the exact action
                        # preimage fields the external verifier
                        # needs to recompute action_digest from
                        # the export (arguments enter only as
                        # their digest, bound in the attempt row).
                        "action_binding": self._action_binding(
                            actor=actor, context=context,
                            component=component,
                            operation_id=operation_id),
                        "attempt_terms_digest": digest({
                            "attempt_terms": {
                                "id": attempt.id,
                                "actor": attempt.actor,
                                "operation_key":
                                    attempt.operation_key,
                                "resource": attempt.resource,
                                "action_digest":
                                    attempt.action_digest,
                                "idempotency_key":
                                    attempt.idempotency_key,
                                "policy_decision_id":
                                    attempt.policy_decision_id,
                                "approval_id": attempt.approval_id,
                                "action_fingerprint":
                                    attempt.action_fingerprint,
                                "plan_id": attempt.plan_id,
                                "task_id": attempt.task_id,
                                "task_phase": attempt.task_phase,
                                "arguments_digest":
                                    attempt.arguments_digest,
                                "grant_id": attempt.grant_id,
                                "session_id": attempt.session_id,
                                "budget_cost": attempt.budget_cost,
                                "created_at":
                                    attempt.created_at.astimezone(
                                        timezone.utc).isoformat(),
                            }}),
                        "approval_required": bool(
                            operation_obj is not None
                            and operation_obj.approval_required),
                        "dual_control": bool(
                            operation_obj is not None
                            and operation_obj.dual_approval_required),
                        "class": (
                            operation_obj.effect_class
                            if operation_obj is not None else ""),
                    },
                )
        except BaseException:
            self._active_attempts.discard(attempt.id)
            self.attempts.pop(attempt.id, None)
            if self._idempotency.get(scoped_key) == attempt.id:
                del self._idempotency[scoped_key]
            self.authority.restore_states(grant_state_before)
            del self.audit.events[audit_len_before:]
            if approval_snapshot is not None and approval_id in self.approvals.approvals:
                approval = self.approvals.approvals[approval_id]
                approval.status, approval.consumed_at = approval_snapshot
            raise

        prepared = _PreparedCall(
            attempt=attempt, handler=handler, arguments=dict(arguments),
            resource=resource, actor=actor, component=component,
            operation_id=operation_id, decision=decision,
            approval_id=approval_id, scoped_key=scoped_key)
        if _defer_dispatch:
            # Batch reservation: the caller holds the prepare lock
            # and the outer store transaction; dispatch happens
            # only after that transaction commits.
            return prepared
        # Reservation is durable; release the prepare lock so other
        # reservations and handlers proceed in parallel.
        if self._ledger_lock._is_owned():  # type: ignore[attr-defined]
            self._ledger_lock.release()
        if self._prepare_lock._is_owned():  # type: ignore[attr-defined]
            self._prepare_lock.release()
        return self._dispatch_prepared(prepared)

    def _classify_outcome(
            self, prepared: _PreparedCall,
            result: Any = None,
            exc: BaseException | None = None) -> _CallOutcome:
        attempt = prepared.attempt
        actor = prepared.actor
        if exc is not None:
            if isinstance(exc, UnknownOutcomeError):
                case = ReconciliationCase(
                    id=f"recon-{uuid.uuid4().hex[:16]}",
                    attempt_id=attempt.id)
                return _CallOutcome(
                    prepared, "unknown_outcome",
                    "tool_call.unknown_outcome",
                    {"attempt_id": attempt.id,
                     "reconciliation_case_id": case.id,
                     "error": scrub_text(str(exc))},
                    error=scrub_text(str(exc)), case=case,
                    raise_error=UnknownOutcomeBlocked(
                        f"outcome unknown for attempt {attempt.id}; "
                        f"reconciliation case {case.id} opened"))
            if not isinstance(exc, Exception):
                case = ReconciliationCase(
                    id=f"recon-{uuid.uuid4().hex[:16]}",
                    attempt_id=attempt.id)
                return _CallOutcome(
                    prepared, "unknown_outcome",
                    "tool_call.unknown_outcome",
                    {"attempt_id": attempt.id,
                     "reconciliation_case_id": case.id},
                    error="handler interrupted before outcome was recorded",
                    case=case, raise_error=exc)
            # Certainty is earned, not assumed (H4): for a non-read
            # operation any handler exception after dispatch is an
            # unknown outcome unless the adapter explicitly proves
            # failure before send via KnownFailure(before_send=True).
            operation_now = prepared.component.operation(
                prepared.operation_id) if prepared.component else None
            is_read = (operation_now is not None
                       and operation_now.effect_class == "read")
            known = is_read or bool(getattr(exc, "before_send", False))
            error = scrub_text(f"{type(exc).__name__}: {exc}")
            if not known:
                case = ReconciliationCase(
                    id=f"recon-{uuid.uuid4().hex[:16]}",
                    attempt_id=attempt.id)
                return _CallOutcome(
                    prepared, "unknown_outcome",
                    "tool_call.unknown_outcome",
                    {"attempt_id": attempt.id,
                     "reconciliation_case_id": case.id,
                     "error": error},
                    error=error, case=case,
                    raise_error=UnknownOutcomeBlocked(
                        f"outcome unknown for attempt {attempt.id}; "
                        f"reconciliation case {case.id} opened"))
            return _CallOutcome(
                prepared, "failed", "tool_call.failed",
                {"attempt_id": attempt.id, "error": error},
                error=error, raise_error=HandlerError(error))
        if not isinstance(result, dict):
            case = ReconciliationCase(
                id=f"recon-{uuid.uuid4().hex[:16]}",
                attempt_id=attempt.id)
            error = (f"handler returned {type(result).__name__}, "
                     "not an object")
            return _CallOutcome(
                prepared, "unknown_outcome",
                "tool_call.unknown_outcome",
                {"attempt_id": attempt.id,
                 "reconciliation_case_id": case.id,
                 "error": error},
                error=error, case=case,
                raise_error=UnknownOutcomeBlocked(
                    f"outcome unknown for attempt {attempt.id}; "
                    f"reconciliation case {case.id} opened"))
        try:
            safe_result = dict(scrub_value(result))
            result_digest = digest(safe_result)
        except Exception:
            case = ReconciliationCase(
                id=f"recon-{uuid.uuid4().hex[:16]}",
                attempt_id=attempt.id)
            error = "handler result could not be recorded safely"
            return _CallOutcome(
                prepared, "unknown_outcome",
                "tool_call.unknown_outcome",
                {"attempt_id": attempt.id,
                 "reconciliation_case_id": case.id,
                 "error": error},
                error=error, case=case,
                raise_error=UnknownOutcomeBlocked(
                    f"outcome unknown for attempt {attempt.id}; "
                    f"reconciliation case {case.id} opened"))
        return _CallOutcome(
            prepared, "succeeded", "tool_call.succeeded",
            {"attempt_id": attempt.id, "result_digest": result_digest},
            result=safe_result)

    def _finish_outcome(self, outcome: _CallOutcome) -> GatewayResult:
        prepared = outcome.prepared
        try:
            self._finish_attempt(
                prepared.attempt, prepared.scoped_key,
                status=outcome.status, result=outcome.result,
                error=outcome.error, audit_event=outcome.audit_event,
                audit_actor=prepared.actor.id,
                audit_payload=outcome.audit_payload, case=outcome.case)
        except Exception as suppressed:
            if outcome.raise_error is not None and not isinstance(
                    outcome.raise_error, Exception):
                # Interrupt path: recording failure is counted and
                # named, never a reason to swallow the interrupt.
                self.suppressed_error_count += 1
                self.last_suppressed_error = (
                    f"unknown_outcome record failed: "
                    f"{type(suppressed).__name__}: {suppressed}")
            else:
                raise
        finally:
            with self._ledger_lock:
                self._active_attempts.discard(prepared.attempt.id)
            with self._condition:
                self._condition.notify_all()
        if outcome.raise_error is not None:
            raise outcome.raise_error
        return GatewayResult(
            attempt_id=prepared.attempt.id,
            status=prepared.attempt.status,
            result=dict(outcome.result or {}),
            policy_decision_id=prepared.decision.id,
            approval_id=prepared.approval_id)

    def _dispatch_prepared(
            self, prepared: _PreparedCall) -> GatewayResult:
        token = _CURRENT_ACTOR.set(prepared.actor)
        try:
            with self._dispatch_scope(prepared.attempt.operation_key):
                result = _call_handler(
                    prepared.handler, dict(prepared.arguments),
                    resource=prepared.resource)
        except BaseException as exc:
            outcome = self._classify_outcome(prepared, exc=exc)
        else:
            outcome = self._classify_outcome(prepared, result=result)
        finally:
            _CURRENT_ACTOR.reset(token)
        return self._finish_outcome(outcome)

    async def _dispatch_prepared_async(
            self, prepared: _PreparedCall) -> _CallOutcome:
        """Dispatch an async (or sync) handler; finish is deferred
        to the caller's batch so outcome recording commits once
        per batch, after every effect in it has happened."""
        import inspect as _inspect
        token = _CURRENT_ACTOR.set(prepared.actor)
        try:
            with self._dispatch_scope(prepared.attempt.operation_key):
                result = _call_handler(
                    prepared.handler, dict(prepared.arguments),
                    resource=prepared.resource)
                if _inspect.isawaitable(result):
                    result = await result
        except BaseException as exc:
            return self._classify_outcome(prepared, exc=exc)
        finally:
            _CURRENT_ACTOR.reset(token)
        return self._classify_outcome(prepared, result=result)

    def prepare_many(
            self, calls: list[dict[str, Any]]) -> list[Any]:
        """Reserve many calls atomically, dispatch none.

        One prepare lock and one store transaction for the whole
        batch: identity, delegation, policy, approval, budget
        charge, idempotency and the intent audit event are
        checked and committed per call exactly as in execute(),
        but with a single commit.  A denied call records its
        denial audit event in the same transaction and returns
        the exception as its entry; an unexpected failure rolls
        the whole batch back before any effect, so retry is
        safe.  Returns _PreparedCall / GatewayResult (replay) /
        exception entries in call order.
        """
        self._check_handler_table()
        results: list[Any] = []
        with self._prepare_lock, self._ledger_lock:
            # H-02 (round 6): the batch is atomic in memory AND
            # store.  Snapshot every in-memory ledger the batch
            # can move; an unexpected failure restores all of it
            # while the store transaction rolls back, so the two
            # never diverge (stuck keys, audit sequence gaps).
            audit_len = len(self.audit.events)
            attempts_before = dict(self.attempts)
            idempotency_before = dict(self._idempotency)
            active_before = set(self._active_attempts)
            cases_before = dict(self.reconciliation_cases)
            grants_before = set(self.authority.grants)
            grant_states = self.authority.snapshot_states(
                list(self.authority.grants.values()))
            approvals_before = {
                approval_id: (approval.status, approval.consumed_at)
                for approval_id, approval
                in self.approvals.approvals.items()}
            try:
                with (self._store.transaction()
                      if self._store is not None else nullcontext()):
                    for call in calls:
                        try:
                            results.append(self._execute_inner(
                                _defer_dispatch=True, **call))
                        except (PolicyDenied, ApprovalError,
                                ValidationError, IdempotencyConflict,
                                UnknownOutcomeBlocked,
                                _WaitForAttempt) as exc:
                            results.append(exc)
            except BaseException:
                del self.audit.events[audit_len:]
                self.attempts.clear()
                self.attempts.update(attempts_before)
                self._idempotency.clear()
                self._idempotency.update(idempotency_before)
                self._active_attempts.clear()
                self._active_attempts.update(active_before)
                self.reconciliation_cases.clear()
                self.reconciliation_cases.update(cases_before)
                for grant_id in set(self.authority.grants) - grants_before:
                    self.authority._reserved_uncount(
                        self.authority.grants[grant_id])
                    self.authority.grants.pop(grant_id, None)
                    self.authority._states.pop(grant_id, None)
                    self.authority._digests.pop(grant_id, None)
                self.authority.restore_states(grant_states)
                for approval_id in list(self.approvals.approvals):
                    if approval_id not in approvals_before:
                        del self.approvals.approvals[approval_id]
                for approval_id, (status, consumed_at) in \
                        approvals_before.items():
                    approval = self.approvals.approvals.get(approval_id)
                    if approval is not None:
                        approval.status = status
                        approval.consumed_at = consumed_at
                with self._condition:
                    self._condition.notify_all()
                raise
        return results

    def finish_many(
            self, outcomes: list[_CallOutcome]) -> list[Any]:
        """Record many outcomes in one store transaction.

        Each outcome still gets its own attempt row update and
        audit event; only the commit is shared.  A kill before
        this commit leaves the attempts running, so recovery
        marks them unknown_outcome and never re-dispatches.
        """
        results: list[Any] = []
        with (self._store.transaction()
              if self._store is not None else nullcontext()):
            for outcome in outcomes:
                try:
                    results.append(self._finish_outcome(outcome))
                except BaseException as exc:
                    results.append(exc)
        return results

    def _finish_attempt(
        self,
        attempt: ToolCallAttempt,
        scoped_key: str,
        *,
        status: str,
        audit_event: str,
        audit_actor: str,
        audit_payload: dict[str, Any],
        result: dict[str, Any] | None = None,
        error: str | None = None,
        case: ReconciliationCase | None = None,
    ) -> None:
        with self._ledger_lock:
            """Persist outcome + audit (+ reconciliation case) atomically."""
            snapshot = (attempt.status, attempt.result, attempt.error, attempt.updated_at)
            audit_len_before = len(self.audit.events)
            attempt.status = status
            if result is not None:
                attempt.result = result
            if error is not None:
                attempt.error = error
            attempt.updated_at = utcnow()
            try:
                with self._store.transaction() if self._store is not None else nullcontext():
                    if self._store is not None:
                        self._store.save_attempt(attempt, scoped_key)
                        if case is not None:
                            self._store.save_case(case)
                    if case is not None:
                        self.reconciliation_cases[case.id] = case
                    self.audit.append(
                        audit_event,
                        actor=audit_actor,
                        subject=attempt.operation_key,
                        payload=audit_payload,
                    )
            except BaseException:
                attempt.status, attempt.result, attempt.error, attempt.updated_at = snapshot
                if case is not None:
                    self.reconciliation_cases.pop(case.id, None)
                del self.audit.events[audit_len_before:]
                raise
            finally:
                with self._condition:
                    self._condition.notify_all()


    def reconcile(
        self,
        case_id: str,
        *,
        resolution: str,
        evidence: Evidence | None = None,
        confirmed_result: dict[str, Any] | None = None,
        evidence_ref: str | None = None,
    ) -> ReconciliationCase:
        """Close an unknown outcome only with typed, verifiable evidence.

        Free-text ``evidence_ref`` is deleted (H3): it raises.  Accepted:
        probe (kernel executes the declared outcome_probe itself),
        external_receipt (verified through that probe), or
        human_attestation: a signed envelope verified against the
        kernel's own principal registry (Q1/R4).  The attested result
        is taken from the caller only when its digest matches the
        signed result_digest; otherwise the recorded result is exactly
        {"reconciled": resolution}.
        """
        if evidence_ref is not None:
            raise ValidationError(
                "evidence_ref free text is not evidence; pass typed Evidence"
            )
        case = self.reconciliation_cases.get(case_id)
        if case is None:
            raise ValidationError("unknown reconciliation case")
        if case.status != "open":
            raise ValidationError(f"reconciliation case is already {case.status}")
        if resolution not in {"succeeded", "failed"}:
            raise ValidationError("resolution must be 'succeeded' or 'failed'")
        if evidence is None or evidence.kind not in {
            "probe", "external_receipt", "human_attestation",
        }:
            raise ValidationError("typed Evidence is required to reconcile")
        attempt = self.attempts[case.attempt_id]
        component_id, _, operation_id = attempt.operation_key.partition(":")
        component = self.registry.get(component_id)
        operation = component.operation(operation_id) if component else None
        result: dict[str, Any] | None = None
        resolver_id = ""
        if evidence.kind in {"probe", "external_receipt"}:
            probe_id = operation.outcome_probe if operation else ""
            probe_handler = self.__handlers.get(f"{component_id}:{probe_id}") if probe_id else None
            if probe_handler is None:
                raise ValidationError(
                    "no outcome_probe declared/registered; probe evidence "
                    "cannot be verified by the kernel"
                )
            with self._dispatch_scope(f"{component_id}:{probe_id}"):
                probe_result = _call_handler(probe_handler, {
                    "idempotency_key": attempt.idempotency_key,
                    "attempt_id": attempt.id,
                    "receipt": evidence.ref,
                }, resource=attempt.resource)
            if not isinstance(probe_result, dict) or "happened" not in probe_result:
                raise ValidationError("outcome_probe must return {'happened': bool, ...}")
            happened = bool(probe_result["happened"])
            if happened != (resolution == "succeeded"):
                raise ValidationError("probe evidence contradicts the resolution")
            result = dict(probe_result.get("result") or {"reconciled": resolution})
            resolver_id = "kernel-probe"
        else:  # human_attestation: envelope only, kernel registry only
            if evidence.envelope is None:
                raise ValidationError(
                    "human_attestation requires a signed envelope from "
                    "an enrolled human; self-asserted identity is refused")
            try:
                record, payload = self.principals.verify(
                    evidence.envelope, purpose="reconcile",
                    different_from=attempt.actor)
            except Exception as exc:
                raise ValidationError(
                    f"human attestation envelope rejected: {exc}") from None
            if payload.get("case_id") != case_id \
                    or payload.get("resolution") != resolution:
                raise ValidationError(
                    "attestation envelope does not match this case")
            if record.kind not in {"user", "human"}:
                raise ValidationError("only an enrolled human may attest")
            if record.id == attempt.actor:
                raise ValidationError(
                    "actor cannot reconcile its own unknown outcome")
            resolver_id = record.id
            signed_digest = payload.get("result_digest")
            if signed_digest:
                if confirmed_result is None or digest(
                        dict(scrub_value(confirmed_result))) != signed_digest:
                    raise ValidationError(
                        "confirmed_result does not match the signed "
                        "result_digest")
                result = dict(confirmed_result)
            else:
                # No signed result: the caller's result is dropped.
                result = {"reconciled": resolution}
        with self._ledger_lock:
            case_snapshot = (case.status, case.resolution, case.evidence_refs, case.resolved_at)
            attempt_snapshot = (attempt.status, attempt.result, attempt.updated_at)
            audit_len_before = len(self.audit.events)
            case.status = f"resolved_{resolution}"
            case.resolution = resolution
            case.evidence_refs = (*case.evidence_refs, f"{evidence.kind}:{evidence.ref}")
            case.resolved_at = utcnow()
            if resolution == "succeeded":
                attempt.status = "reconciled_succeeded"
                attempt.result = dict(scrub_value(result or {}))
            else:
                # reconciled_failed is terminal and never replays a result.
                attempt.status = "reconciled_failed"
                attempt.result = None
            attempt.updated_at = utcnow()
            result_digest = digest(attempt.result) if attempt.result is not None else None
            try:
                with self._store.transaction() if self._store is not None else nullcontext():
                    if self._store is not None:
                        scoped_key = next(
                            key for key, value in self._idempotency.items() if value == attempt.id
                        )
                        self._store.save_attempt(attempt, scoped_key)
                        self._store.save_case(case)
                        if evidence.kind == "human_attestation" \
                                and evidence.envelope is not None:
                            # Q2: reconciliation attestation artifact.
                            self._store.save_authority_artifact(
                                kind="reconciliation",
                                subject_id=case.id,
                                envelope=evidence.envelope)
                    self.audit.append(
                        "tool_call.reconciled",
                        actor=resolver_id,
                        subject=attempt.operation_key,
                        payload={
                            "attempt_id": attempt.id,
                            "reconciliation_case_id": case.id,
                            "resolution": resolution,
                            "evidence_kind": evidence.kind,
                            "evidence_ref": f"{evidence.kind}:{evidence.ref}",
                            "result_digest": result_digest,
                        },
                    )
            except BaseException:
                case.status, case.resolution, case.evidence_refs, case.resolved_at = case_snapshot
                attempt.status, attempt.result, attempt.updated_at = attempt_snapshot
                del self.audit.events[audit_len_before:]
                raise
            return case

    def reconcile_auto(self) -> list[str]:
        """Close open cases whose declared outcome_probe can decide."""
        closed: list[str] = []
        for case in list(self.reconciliation_cases.values()):
            if case.status != "open":
                continue
            attempt = self.attempts[case.attempt_id]
            component_id, _, operation_id = attempt.operation_key.partition(":")
            component = self.registry.get(component_id)
            operation = component.operation(operation_id) if component else None
            if operation is None or not operation.outcome_probe:
                continue
            probe_handler = self.__handlers.get(
                f"{component_id}:{operation.outcome_probe}")
            if probe_handler is None:
                continue
            try:
                with self._dispatch_scope(
                        f"{component_id}:{operation.outcome_probe}"):
                    probe_result = _call_handler(probe_handler, {
                        "idempotency_key": attempt.idempotency_key,
                        "attempt_id": attempt.id, "receipt": "",
                    }, resource=attempt.resource)
            except Exception:  # silent-ok: named best-effort path; failure is judged elsewhere
                continue
            if not isinstance(probe_result, dict) or "happened" not in probe_result:
                continue
            self.reconcile(
                case.id,
                resolution="succeeded" if probe_result["happened"] else "failed",
                evidence=Evidence(kind="probe", ref="auto"),
            )
            closed.append(case.id)
        return closed
