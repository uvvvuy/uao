"""Conformance Kit: prove an adapter honours its declared contract (P8.3).

A domain pack (see :mod:`uao.domain_packs`) declares what an operation
*is*; this kit checks that a concrete adapter *behaves* that way before
it is activated.  Passing the kit is meant to be a precondition of the
inbox ``test`` stage; wiring it into the CLI/inbox pipeline is separate
work -- this module is the executable check itself, usable from tests,
bootstrap code, or a future ``uao conformance`` command.

Handler protocol
----------------
The subject handler is a callable::

    handler(arguments: dict, *, idempotency_key: str,
            fault: str | None = None) -> dict

``fault="timeout_after_send"`` is the kit's fault-injection seam: the
adapter must simulate (or, in a real transport wrapper, translate) the
case where the request was sent and the effect applied but the response
was lost.  A conforming adapter raises
:class:`uao.errors.UnknownOutcomeError` in exactly that case -- never a
plain timeout, never a known-failure error -- because after the first
byte leaves, certainty is earned via the outcome probe, not assumed.
An adapter with no such seam fails that check honestly rather than
passing by omission.

Probe and compensation handlers use the same signature.  A probe result
must be a dict carrying ``"occurred": bool`` for the idempotency key it
was asked about; it may also carry ``"effect_count": int``.

Checks (each reported separately; ``skipped`` is never silently a pass)
-----------------------------------------------------------------------
1. ``input_output_schema``  valid sample accepted, output matches the
   output schema, and a mutated invalid input is rejected by the
   handler itself.
2. ``timeout_after_send_unknown``  fault seam raises UnknownOutcomeError
   (non-read operations; skipped for reads, where a retry is safe).
3. ``outcome_probe_honest``  probe says not-occurred for a fresh key,
   occurred after a real effect, and occurred after the timeout fault.
4. ``idempotent_replay_no_duplicate``  same key twice applies the effect
   once (verified via effect counter / probe count when available).
5. ``no_secrets_in_output_or_errors``  no secret field names, secret
   patterns, or the supplied canary in any captured output or error.
6. ``compensation_reverses_effect``  compensation actually undoes the
   effect (probe/counter returns to the pre-effect state).
7. ``safety_envelope_rejects_out_of_bounds``  out-of-envelope arguments
   are rejected and apply no effect.
8. ``resource_binding``  the effect lands exactly on the resource
   derived from the arguments via resource_template (R7), observed
   through the subject's resource_reader.

Honest limits: the kit runs the handler in-process with synthetic
arguments.  It proves contract behaviour of the adapter callable, not
of a remote system behind it; a network adapter still needs its
transport-level unknown-outcome translation exercised against a real
(or faithfully simulated) endpoint.  Where the kit cannot observe an
effect count it says so in the check detail instead of claiming proof.
"""

from __future__ import annotations

import copy
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .canonical import contains_secret_field, scrub_text, scrub_value
from .domain_packs import (
    DomainOperation, enforce_safety_envelope, render_resource,
)
from .errors import UnknownOutcomeError, ValidationError
from .schema_validation import schema_errors

Handler = Callable[..., dict[str, Any]]

PASS, FAIL, SKIPPED = "pass", "fail", "skipped"


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str  # pass | fail | skipped
    detail: str = ""

    def to_record(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class ConformanceReport:
    operation_key: str
    effect_class: str
    checks: tuple[CheckResult, ...]

    @property
    def ok(self) -> bool:
        return all(check.status != FAIL for check in self.checks)

    @property
    def passed(self) -> int:
        return sum(1 for c in self.checks if c.status == PASS)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.checks if c.status == FAIL)

    @property
    def skipped(self) -> int:
        return sum(1 for c in self.checks if c.status == SKIPPED)

    def check(self, name: str) -> CheckResult:
        for result in self.checks:
            if result.name == name:
                return result
        raise KeyError(name)

    def to_record(self) -> dict[str, Any]:
        return {
            "operation_key": self.operation_key,
            "effect_class": self.effect_class,
            "ok": self.ok,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "checks": [check.to_record() for check in self.checks],
        }


@dataclass
class ConformanceSubject:
    """An adapter under test plus the synthetic inputs the kit needs."""

    operation: DomainOperation
    handler: Handler
    sample_arguments: dict[str, Any]
    probe: Handler | None = None
    compensate: Handler | None = None
    # Probe arguments for a given idempotency key; defaults to the sample
    # arguments plus the key, which suits probes keyed by resource fields.
    probe_arguments: Callable[[str], dict[str, Any]] | None = None
    compensation_arguments: dict[str, Any] | None = None
    out_of_envelope_arguments: dict[str, Any] | None = None
    # Arguments carrying a canary secret the handler must not echo back.
    secret_arguments: dict[str, Any] | None = None
    secret_canary: str = ""
    # Direct effect observation, when the test rig can provide it.  This
    # is the strongest evidence for the replay/compensation checks.
    effect_counter: Callable[[], int] | None = None
    # Direct resource observation: reader(resource) -> state/None.
    # Proves the effect landed on the derived resource, not another.
    resource_reader: Callable[[str], Any] | None = None


def guard_operation(operation: DomainOperation, handler: Handler) -> Handler:
    """Wrap a handler so the declared contract is enforced around it.

    Input schema and safety envelope are checked before dispatch (the
    envelope cannot be overridden by approval), the output must match
    the output schema, and secret material in the output fails closed.
    This is the recommended adapter shape; the kit can then verify the
    wrapped handler end to end.
    """

    def guarded(
        arguments: dict[str, Any],
        *,
        idempotency_key: str = "",
        fault: str | None = None,
    ) -> dict[str, Any]:
        errors = schema_errors(dict(arguments), operation.input_schema)
        if errors:
            raise ValidationError(
                f"{operation.operation_key} input_schema: " + "; ".join(errors)
            )
        enforce_safety_envelope(operation, arguments)
        try:
            resource = render_resource(operation, arguments)
        except Exception:
            resource = None
        try:
            result = handler(
                dict(arguments), idempotency_key=idempotency_key,
                fault=fault, resource=resource)
        except TypeError:
            result = handler(
                dict(arguments), idempotency_key=idempotency_key,
                fault=fault)
        if not isinstance(result, dict):
            raise ValidationError(
                f"{operation.operation_key} handler must return a dict"
            )
        errors = schema_errors(result, operation.output_schema)
        if errors:
            raise ValidationError(
                f"{operation.operation_key} output_schema: " + "; ".join(errors)
            )
        if contains_secret_field(result):
            raise ValidationError(
                f"{operation.operation_key} output contains secret material; refused"
            )
        return scrub_value(result)

    return guarded


class _Kit:
    def __init__(self, subject: ConformanceSubject) -> None:
        self.subject = subject
        self.op = subject.operation
        self.captured: list[Any] = []  # outputs and error strings, for secrets
        self._counter = 0

    # -- plumbing ---------------------------------------------------------
    def key(self, label: str) -> str:
        self._counter += 1
        return f"conformance-{label}-{self._counter}-{uuid.uuid4().hex[:8]}"

    def call(
        self, handler: Handler, arguments: Mapping[str, Any], key: str,
        fault: str | None = None,
    ) -> dict[str, Any]:
        try:
            result = handler(
                copy.deepcopy(dict(arguments)),
                idempotency_key=key, fault=fault,
            )
        except Exception as exc:
            self.captured.append(f"{type(exc).__name__}: {exc}")
            raise
        self.captured.append(copy.deepcopy(result))
        return result

    def probe_for(self, key: str) -> dict[str, Any]:
        assert self.subject.probe is not None
        if self.subject.probe_arguments is not None:
            arguments = self.subject.probe_arguments(key)
        else:
            arguments = {**self.subject.sample_arguments, "idempotency_key": key}
        return self.call(self.subject.probe, arguments, self.key("probe"))

    def effect_count(self) -> int | None:
        if self.subject.effect_counter is None:
            return None
        return int(self.subject.effect_counter())

    # -- checks -----------------------------------------------------------
    def check_schema(self) -> CheckResult:
        name = "input_output_schema"
        sample = self.subject.sample_arguments
        errors = schema_errors(sample, self.op.input_schema)
        if errors:
            return CheckResult(name, FAIL, f"sample_arguments invalid: {errors}")
        try:
            result = self.call(self.subject.handler, sample, self.key("schema"))
        except Exception as exc:
            return CheckResult(
                name, FAIL, f"valid sample rejected: {type(exc).__name__}: {exc}"
            )
        if not isinstance(result, dict):
            return CheckResult(name, FAIL, "handler did not return a dict")
        errors = schema_errors(result, self.op.output_schema)
        if errors:
            return CheckResult(name, FAIL, f"output violates output_schema: {errors}")
        invalid = self._mutated_invalid(sample)
        if invalid is None:
            return CheckResult(
                name, PASS,
                "valid sample accepted and output conforms; no invalid-input "
                "mutation could be constructed from the schema",
            )
        try:
            self.call(self.subject.handler, invalid, self.key("schema-invalid"))
        except Exception:
            return CheckResult(
                name, PASS, "valid sample conforms; invalid input rejected"
            )
        return CheckResult(
            name, FAIL,
            "handler accepted input that violates input_schema "
            f"({schema_errors(invalid, self.op.input_schema)})",
        )

    def _mutated_invalid(self, sample: dict[str, Any]) -> dict[str, Any] | None:
        required = self.op.input_schema.get("required") or []
        for field_name in required:
            if field_name in sample:
                mutated = dict(sample)
                del mutated[field_name]
                if schema_errors(mutated, self.op.input_schema):
                    return mutated
        properties = self.op.input_schema.get("properties") or {}
        for field_name, subschema in properties.items():
            if field_name not in sample or not isinstance(subschema, dict):
                continue
            for bad in ({"__invalid__": True}, ["__invalid__"], None):
                mutated = dict(sample)
                mutated[field_name] = bad
                if schema_errors(mutated, self.op.input_schema):
                    return mutated
        if self.op.input_schema.get("additionalProperties") is False:
            mutated = {**sample, "__unexpected_field__": 1}
            if schema_errors(mutated, self.op.input_schema):
                return mutated
        return None

    def check_timeout(self) -> tuple[CheckResult, str | None]:
        name = "timeout_after_send_unknown"
        if self.op.is_read:
            return CheckResult(
                name, SKIPPED,
                "read operation: a timeout may be retried safely, "
                "unknown-outcome translation not required",
            ), None
        key = self.key("timeout")
        try:
            self.call(
                self.subject.handler, self.subject.sample_arguments, key,
                fault="timeout_after_send",
            )
        except UnknownOutcomeError:
            return CheckResult(
                name, PASS,
                "timeout after send raised UnknownOutcomeError; "
                "outcome must be probed, not retried blindly",
            ), key
        except Exception as exc:
            return CheckResult(
                name, FAIL,
                f"timeout after send raised {type(exc).__name__} instead of "
                "UnknownOutcomeError; the caller would treat a possibly-"
                "applied effect as a known failure",
            ), key
        return CheckResult(
            name, FAIL,
            "timeout after send returned normally; the adapter has no "
            "unknown-outcome translation (or ignores the fault seam)",
        ), key

    def check_probe(self, timeout_key: str | None) -> CheckResult:
        name = "outcome_probe_honest"
        if not self.op.outcome_probe:
            return CheckResult(
                name, SKIPPED,
                "operation declares no outcome_probe"
                + (" (manual reconciliation declared)"
                   if self.op.manual_reconciliation else ""),
            )
        if self.subject.probe is None:
            return CheckResult(
                name, FAIL,
                f"contract declares outcome_probe {self.op.outcome_probe!r} "
                "but the subject supplies no probe handler",
            )
        try:
            fresh = self.probe_for(self.key("never-applied"))
            if fresh.get("occurred") is not False:
                return CheckResult(
                    name, FAIL,
                    f"probe claimed occurred={fresh.get('occurred')!r} for a "
                    "key that was never applied",
                )
            applied_key = self.key("probe-applied")
            self.call(self.subject.handler, self.subject.sample_arguments, applied_key)
            after = self.probe_for(applied_key)
            if after.get("occurred") is not True:
                return CheckResult(
                    name, FAIL,
                    "probe denied an effect that was just applied "
                    f"(occurred={after.get('occurred')!r})",
                )
            if timeout_key is not None:
                timed = self.probe_for(timeout_key)
                if timed.get("occurred") is not True:
                    return CheckResult(
                        name, FAIL,
                        "probe denied the effect applied before the "
                        "timeout-after-send fault; reconciliation would "
                        "wrongly conclude nothing happened",
                    )
        except Exception as exc:
            return CheckResult(
                name, FAIL, f"probe raised {type(exc).__name__}: {exc}"
            )
        return CheckResult(
            name, PASS,
            "probe answered not-occurred before, occurred after a real "
            "effect" + (" and after the timeout fault" if timeout_key else ""),
        )

    def check_idempotent_replay(self) -> CheckResult:
        name = "idempotent_replay_no_duplicate"
        if self.op.effect_class != "idempotent_keyed":
            return CheckResult(
                name, SKIPPED,
                f"effect_class={self.op.effect_class}; keyed replay "
                "deduplication is only contracted for idempotent_keyed",
            )
        key = self.key("replay")
        before = self.effect_count()
        try:
            first = self.call(self.subject.handler, self.subject.sample_arguments, key)
            second = self.call(self.subject.handler, self.subject.sample_arguments, key)
        except Exception as exc:
            return CheckResult(
                name, FAIL, f"replay raised {type(exc).__name__}: {exc}"
            )
        after = self.effect_count()
        if before is not None and after is not None:
            if after - before != 1:
                return CheckResult(
                    name, FAIL,
                    f"same idempotency key applied the effect "
                    f"{after - before} times (effect counter)",
                )
            return CheckResult(
                name, PASS, "same key twice, effect counter moved exactly once"
            )
        if self.subject.probe is not None:
            try:
                probed = self.probe_for(key)
            except Exception as exc:
                return CheckResult(name, FAIL, f"probe raised {type(exc).__name__}: {exc}")
            count = probed.get("effect_count")
            if isinstance(count, int) and not isinstance(count, bool):
                if count != 1:
                    return CheckResult(
                        name, FAIL, f"probe reports effect_count={count} for one key"
                    )
                return CheckResult(name, PASS, "probe reports effect_count=1 for the key")
        if first != second:
            return CheckResult(
                name, FAIL,
                "replay returned a different result and no effect counter "
                "or probe count is available to prove deduplication",
            )
        return CheckResult(
            name, PASS,
            "replay returned the identical result; no effect counter or "
            "probe count was available, so deduplication is evidenced by "
            "result equality only (weaker)",
        )


    def check_resource_binding(self) -> CheckResult:
        """Effect must land on the derived resource, not another (R7)."""
        name = "resource_binding"
        if self.op.is_read:
            return CheckResult(
                name, SKIPPED, "read operation: no effect to bind")
        if self.subject.resource_reader is None:
            return CheckResult(
                name, FAIL,
                "no resource_reader supplied; the kit cannot prove the "
                "effect landed on the derived resource")
        # Unique placeholder values so earlier checks cannot mask this.
        arguments = dict(self.subject.sample_arguments)
        token = uuid.uuid4().hex[:8]
        import re as _re
        for placeholder in _re.findall(r"\{([^{}]+)\}",
                                       self.op.resource_template):
            if placeholder in arguments:
                arguments[placeholder] = f"{arguments[placeholder]}-{token}"
        try:
            derived = render_resource(self.op, arguments)
        except Exception as exc:
            return CheckResult(
                name, FAIL, f"cannot derive resource: {exc}")
        other = derived + "-other"
        try:
            if self.subject.resource_reader(derived):
                return CheckResult(
                    name, FAIL,
                    f"derived resource {derived!r} already had state "
                    "before the call; binding unprovable")
            self.call(self.subject.handler, arguments,
                      self.key("resource-binding"))
        except Exception as exc:
            return CheckResult(
                name, FAIL,
                f"handler rejected derived-resource call: "
                f"{type(exc).__name__}: {exc}")
        if not self.subject.resource_reader(derived):
            return CheckResult(
                name, FAIL,
                f"effect did not land on derived resource {derived!r}")
        if self.subject.resource_reader(other):
            return CheckResult(
                name, FAIL,
                f"effect also landed on non-authorised resource {other!r}")
        return CheckResult(
            name, PASS,
            f"effect landed exactly on derived resource {derived!r}")

    def check_secrets(self) -> CheckResult:
        name = "no_secrets_in_output_or_errors"
        canary = self.subject.secret_canary
        if self.subject.secret_arguments is not None:
            try:
                self.call(
                    self.subject.handler, self.subject.secret_arguments,
                    self.key("secret-canary"),
                )
            except Exception:  # silent-ok: probe failure is no evidence; case stays open
                pass  # the error text is captured and scanned below
        problems: list[str] = []
        for item in self.captured:
            if contains_secret_field(item):
                problems.append("secret-looking field name in output/error")
                break
        for item in self.captured:
            text = item if isinstance(item, str) else repr(item)
            if canary and canary in text:
                problems.append("secret canary echoed in output/error")
                break
            if scrub_text(text) != text:
                problems.append("secret-pattern material in output/error")
                break
        if problems:
            return CheckResult(name, FAIL, "; ".join(sorted(set(problems))))
        detail = (
            f"scanned {len(self.captured)} captured outputs/errors; "
            "no secret fields, patterns"
            + (", or canary" if canary else
               " (no canary supplied; scan is observational only)")
        )
        return CheckResult(name, PASS, detail)

    def check_compensation(self) -> CheckResult:
        name = "compensation_reverses_effect"
        if self.op.reversibility != "compensable":
            return CheckResult(
                name, SKIPPED, "operation declares reversibility=none"
            )
        if self.subject.compensate is None:
            return CheckResult(
                name, FAIL,
                f"contract declares compensation_operation "
                f"{self.op.compensation_operation!r} but the subject "
                "supplies no compensation handler",
            )
        key = self.key("compensate")
        before = self.effect_count()
        try:
            self.call(self.subject.handler, self.subject.sample_arguments, key)
            mid = self.effect_count()
            arguments = self.subject.compensation_arguments \
                or self.subject.sample_arguments
            self.call(self.subject.compensate, arguments, self.key("compensate-undo"))
        except Exception as exc:
            return CheckResult(
                name, FAIL, f"compensation path raised {type(exc).__name__}: {exc}"
            )
        after = self.effect_count()
        if before is not None and mid is not None and after is not None:
            # Earlier checks may already have applied the same sample
            # effect, so "mid == before" is not a failure by itself; the
            # compensation must still move the effect state back down.
            if after < mid or (mid > before and after == before):
                return CheckResult(
                    name, PASS,
                    f"effect counter {before} -> {mid} -> {after}; "
                    "compensation reversed the effect state",
                )
            return CheckResult(
                name, FAIL,
                f"effect counter {before} -> {mid} -> {after}; "
                "compensation did not reverse the effect",
            )
        if self.subject.probe is not None:
            try:
                probed = self.probe_for(key)
            except Exception as exc:
                return CheckResult(name, FAIL, f"probe raised {type(exc).__name__}: {exc}")
            if probed.get("occurred") is False:
                return CheckResult(
                    name, PASS, "probe reports the effect no longer occurred"
                )
            return CheckResult(
                name, FAIL,
                f"probe still reports occurred={probed.get('occurred')!r} "
                "after compensation",
            )
        return CheckResult(
            name, FAIL,
            "compensation ran but neither an effect counter nor a probe "
            "is available to prove the effect was reversed",
        )

    def check_envelope(self) -> CheckResult:
        name = "safety_envelope_rejects_out_of_bounds"
        if not self.op.safety_envelope:
            return CheckResult(name, SKIPPED, "operation declares no safety_envelope")
        arguments = self.subject.out_of_envelope_arguments \
            or self._out_of_bounds_arguments()
        if arguments is None:
            return CheckResult(
                name, FAIL,
                "could not construct out-of-envelope arguments from the sample",
            )
        before = self.effect_count()
        try:
            self.call(self.subject.handler, arguments, self.key("envelope"))
        except Exception as exc:
            after = self.effect_count()
            if before is not None and after is not None and after != before:
                return CheckResult(
                    name, FAIL,
                    "out-of-envelope call was rejected but still applied an effect",
                )
            return CheckResult(
                name, PASS,
                f"out-of-envelope arguments rejected ({type(exc).__name__})"
                + (" with no effect applied" if before is not None else ""),
            )
        return CheckResult(
            name, FAIL,
            "handler accepted arguments outside the safety_envelope; "
            "approval must never be able to override physical bounds",
        )

    def _out_of_bounds_arguments(self) -> dict[str, Any] | None:
        for field_name, bound in (self.op.safety_envelope or {}).items():
            arguments = dict(self.subject.sample_arguments)
            span = float(bound["max"]) - float(bound["min"])
            step = span if span > 0 else 1.0
            arguments[field_name] = float(bound["max"]) + step
            return arguments
        return None

    def run(self) -> ConformanceReport:
        checks: list[CheckResult] = []
        checks.append(self.check_schema())
        timeout_check, timeout_key = self.check_timeout()
        checks.append(timeout_check)
        checks.append(self.check_probe(timeout_key if timeout_check.status == PASS else None))
        checks.append(self.check_idempotent_replay())
        checks.append(self.check_compensation())
        checks.append(self.check_envelope())
        checks.append(self.check_resource_binding())
        checks.append(self.check_secrets())  # last: scans everything captured
        return ConformanceReport(
            operation_key=self.op.operation_key,
            effect_class=self.op.effect_class,
            checks=tuple(checks),
        )


class ConformanceKit:
    """Runs the P8.3 checks against one adapter subject."""

    def run(self, subject: ConformanceSubject) -> ConformanceReport:
        return _Kit(subject).run()


def run_conformance(subject: ConformanceSubject) -> ConformanceReport:
    return ConformanceKit().run(subject)
