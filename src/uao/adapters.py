"""Universal adapter SDK: one execution contract for every capability kind.

Agents, models, tools, libraries, algorithms, workflows, data sources,
services/APIs, humans, teams, and companies all enter UAO the same way:
a registered component with operations, executed only through the
ToolGateway (policy, delegation, approval, idempotency, audit).  An adapter
never grants itself authority; it only translates a gateway-approved call
into a local callable, a restricted subprocess, an allowlisted HTTP call,
a read-only data query, or a human/company task with evidence.

Nothing here controls people or companies.  Human/company adapters assign
tasks, track acceptance, deadlines, escalation, and completion evidence;
the human side decides.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from .canonical import redact, scrub_text
from .errors import AdapterError, ValidationError
from .gateway import ToolGateway, current_gateway_actor
from .isolation import FilePolicy, NetworkPolicy, ResourceLimits, SafeHttpClient, SubprocessPolicy, _canonical_origin, _checked_path, run_restricted_subprocess
from .models import Component, ComponentKind, LifecycleState, Operation, SideEffect, utcnow
from .registry import CapabilityRegistry

Handler = Callable[[dict[str, Any]], dict[str, Any]]

ALL_KINDS = frozenset(kind.value for kind in ComponentKind) - {"credential", "adapter"}


@dataclass(frozen=True)
class AdapterSpec:
    """Declarative description of one adapter-backed operation."""

    component_id: str
    kind: str
    name: str
    operation_id: str
    version: str = "1.0.0"
    capability: str = ""  # discovery tag, e.g. "text.summarize"
    side_effect: SideEffect = SideEffect.READ_ONLY
    approval_required: bool = False
    required_scopes: frozenset[str] = frozenset()
    reversible: bool = False
    cost_units: float = 1.0
    quality: float = 0.8  # 0..1 prior, refined by observed feedback
    tags: frozenset[str] = frozenset()
    description: str = ""
    # Universal contract passthrough (P2/P5/P8)
    resource_template: str = ""
    effect_class: str = ""
    outcome_probe: str = ""
    input_schema: dict | None = None
    output_schema: dict | None = None
    compensation_operation: str = ""
    latency_class: str = "interactive"
    evidence_type: str = ""
    safety_envelope: dict = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.kind not in ALL_KINDS:
            raise ValidationError(f"unsupported adapter kind: {self.kind}")
        for label, value in (("component_id", self.component_id), ("operation_id", self.operation_id), ("version", self.version)):
            if not isinstance(value, str) or not value.strip() or len(value) > 200 or ":" in value or any(ord(c) <= 32 or ord(c) == 127 for c in value):
                raise ValidationError(f"invalid adapter {label}")
        if isinstance(self.quality, bool) or not math.isfinite(self.quality) or not 0.0 <= self.quality <= 1.0:
            raise ValidationError("quality must be finite and between 0 and 1")
        if isinstance(self.cost_units, bool) or not math.isfinite(self.cost_units) or not 0 <= self.cost_units <= 1_000_000:
            raise ValidationError("cost_units must be finite and within cap")

    @property
    def operation_key(self) -> str:
        return f"{self.component_id}:{self.operation_id}"

    @property
    def discovery_tag(self) -> str:
        return self.capability or self.operation_id


class Adapter:
    """Base contract.  ``execute`` runs only after gateway approval."""

    spec: AdapterSpec

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def compensate(self, arguments: dict[str, Any]) -> dict[str, Any]:
        raise AdapterError(f"{self.spec.operation_key} has no compensation")

    def health(self) -> dict[str, Any]:
        return {"healthy": True, "detail": "local adapter"}


class CallableAdapter(Adapter):
    """Python callable: tools, libraries, algorithms, agents, models."""

    def __init__(
        self,
        spec: AdapterSpec,
        func: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        compensate: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.spec = spec
        self._func = func
        self._compensate = compensate

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        result = self._func(dict(arguments))
        if not isinstance(result, dict):
            raise AdapterError("callable adapter must return a dict")
        return result

    def compensate(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if self._compensate is None:
            return super().compensate(arguments)
        return self._compensate(dict(arguments))


class ModelAdapter(CallableAdapter):
    """Model/agent adapter with operator-fixed generation options.

    Arguments may carry prompt/messages only.  Model choice and sampling /
    token options are fixed at registration; caller overrides are refused
    rather than silently honoured (authority must not come from arguments).
    """

    def __init__(
        self, spec: AdapterSpec,
        func: Callable[[dict[str, Any]], dict[str, Any]], *,
        fixed_options: dict[str, Any] | None = None,
        max_input_chars: int = 200_000,
        compensate: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(spec, func, compensate=compensate)
        options = dict(fixed_options or {})
        allowed = {"temperature", "max_tokens", "top_p", "model"}
        if set(options) - allowed:
            raise ValidationError("unsupported fixed model option")
        if "temperature" in options and not 0 <= float(options["temperature"]) <= 2:
            raise ValidationError("temperature out of range")
        if "top_p" in options and not 0 < float(options["top_p"]) <= 1:
            raise ValidationError("top_p out of range")
        if "max_tokens" in options and not 1 <= int(options["max_tokens"]) <= 200_000:
            raise ValidationError("max_tokens out of range")
        if not 1 <= max_input_chars <= 2_000_000:
            raise ValidationError("max_input_chars out of range")
        self.fixed_options = options
        self.max_input_chars = max_input_chars

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        forbidden = {"model", "options", "temperature", "max_tokens", "top_p"} & set(arguments)
        if forbidden:
            raise AdapterError(f"model option override refused: {sorted(forbidden)}")
        prompt = arguments.get("prompt", "")
        messages = arguments.get("messages", [])
        if prompt and not isinstance(prompt, str):
            raise AdapterError("prompt must be a string")
        if messages and not isinstance(messages, list):
            raise AdapterError("messages must be a list")
        if not prompt and not messages:
            raise AdapterError("model call requires prompt or messages")
        if len(messages) > 200:
            raise AdapterError("too many model messages")
        total = len(prompt)
        clean_messages: list[dict[str, Any]] = []
        for message in messages:
            if not isinstance(message, dict) or set(message) - {"role", "content"}:
                raise AdapterError("model messages may contain only role/content")
            role, content = message.get("role"), message.get("content")
            if role not in {"system", "user", "assistant", "tool"} or not isinstance(content, str):
                raise AdapterError("invalid model message")
            total += len(content)
            clean_messages.append({"role": role, "content": content})
        if total > self.max_input_chars:
            raise AdapterError("model input exceeded cap")
        result = self._func({
            "prompt": prompt, "messages": clean_messages,
            "options": dict(self.fixed_options),
        })
        if isinstance(result, str):
            return {"text": scrub_text(result), "model_component": self.spec.component_id}
        if isinstance(result, dict):
            return {"text": scrub_text(str(result.get("text", ""))),
                    **{k: v for k, v in redact(result).items() if k != "text"}}
        raise AdapterError("model transport must return text or a dict")

class SubprocessAdapter(Adapter):
    """Restricted subprocess via the isolation policy layer.

    Fixed argv allowlist, no shell, JSON stdin/stdout, minimal env,
    resource limits, output caps, optional working-directory jail, and
    optional last-moment secret-env injection from a broker lease.
    """

    def __init__(
        self,
        spec: AdapterSpec,
        argv: list[str],
        *,
        allowed_executables: frozenset[str],
        timeout_seconds: float = 10.0,
        max_output_bytes: int = 1_000_000,
        cwd: str | Path | None = None,
        limits: ResourceLimits | None = None,
        file_policy: FilePolicy | None = None,
        secret_env_provider: Callable[[], dict[str, str]] | None = None,
    ) -> None:
        self.spec = spec
        self.argv = list(argv)
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.cwd = cwd
        self.secret_env_provider = secret_env_provider
        base_limits = limits or ResourceLimits(
            timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes
        )
        self.policy = SubprocessPolicy(
            allowed_executables=allowed_executables,
            limits=base_limits,
            file_policy=file_policy,
        )
        self.policy.validate_argv(self.argv)

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        secret_env = self.secret_env_provider() if self.secret_env_provider else None
        return run_restricted_subprocess(
            self.argv,
            policy=self.policy,
            input_json=dict(arguments),
            secret_env=secret_env,
            cwd=self.cwd,
        )


def _host_is_private(host: str) -> bool:
    host=host.rstrip(".").lower()
    if host in {"localhost"} or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not ip.is_global


class HttpAdapter(Adapter):
    """Allowlisted HTTP service/API adapter with SSRF/DNS/redirect guards.

    Headers may come from a secret-broker lease provider; raw secrets
    never travel in arguments, manifests, or audit payloads.
    """

    def __init__(
        self,
        spec: AdapterSpec,
        base_url: str,
        *,
        allowed_origins: frozenset[str],
        path: str = "/",
        method: str = "POST",
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 1_000_000,
        allow_private: bool = False,
        header_provider: Callable[[], dict[str, str]] | None = None,
        network_policy: NetworkPolicy | None = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValidationError(f"invalid base_url: {base_url}")
        origin = _canonical_origin(base_url.rstrip("/"))
        if origin not in {_canonical_origin(item) for item in allowed_origins}:
            raise ValidationError(f"origin not allowlisted: {origin}")
        if _host_is_private(parsed.hostname) and not allow_private:
            raise ValidationError(
                "private/loopback origin requires explicit allow_private=True"
            )
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValidationError("base_url must be a bare origin without credentials/query/path")
        if method.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValidationError("HTTP method not allowed")
        self.spec = spec
        self.base_url = origin
        self.path = _checked_path(path if path.startswith("/") else "/" + path)
        self.method = method.upper()
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.header_provider = header_provider
        if network_policy is not None:
            if {_canonical_origin(x) for x in network_policy.allowed_origins} != {origin}:
                raise ValidationError("network_policy origins must equal the fixed adapter origin")
            if network_policy.allowed_path_prefixes != (self.path,):
                raise ValidationError("network_policy path must equal the fixed adapter path")
            if self.method not in network_policy.allowed_methods:
                raise ValidationError("network_policy does not allow the fixed method")
        self.client = SafeHttpClient(
            network_policy
            or NetworkPolicy(
                allowed_origins=allowed_origins,
                allow_private=allow_private,
                timeout_seconds=timeout_seconds,
                max_response_bytes=max_response_bytes,
                allowed_methods=frozenset({self.method}),
                allowed_path_prefixes=(self.path,),
            )
        )

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        headers = self.header_provider() if self.header_provider else None
        body = dict(arguments) if self.method != "GET" else None
        status, result, _headers = self.client.request_json(
            self.method, self.base_url + self.path, body=body, headers=headers
        )
        return {"http_status": status, **result}


class SQLiteDataSourceAdapter(Adapter):
    """Read-only data source: named, allowlisted queries with parameters."""

    def __init__(
        self, spec: AdapterSpec, db_path: str | Path, *,
        queries: dict[str, str], max_rows: int = 1000,
        timeout_seconds: float = 5.0,
    ) -> None:
        if not queries or len(queries) > 100:
            raise ValidationError("data source requires 1..100 named queries")
        if isinstance(max_rows, bool) or not 1 <= max_rows <= 10_000:
            raise ValidationError("max_rows out of range")
        if not math.isfinite(timeout_seconds) or not 0.01 <= timeout_seconds <= 30:
            raise ValidationError("data source timeout out of range")
        for name, sql in queries.items():
            if not isinstance(name, str) or not name or len(name) > 100:
                raise ValidationError("invalid query name")
            if not isinstance(sql, str) or len(sql) > 20_000:
                raise ValidationError(f"query {name} is too large")
            lowered = sql.strip().lower()
            body = lowered[:-1].rstrip() if lowered.endswith(";") else lowered
            if not (body.startswith("select ") or body.startswith("with ")) or ";" in body:
                raise ValidationError(f"query {name} must be a single SELECT")
            if "--" in body or "/*" in body:
                raise ValidationError(f"query {name} must not contain comments")
        self.spec = spec
        self.db_path = Path(db_path).expanduser()
        self.queries = dict(queries)
        self.max_rows = int(max_rows)
        self.timeout_seconds = float(timeout_seconds)

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        name = str(arguments.get("query", ""))
        sql = self.queries.get(name)
        if sql is None:
            raise AdapterError(f"query not allowlisted: {name}")
        params = arguments.get("params", [])
        if not isinstance(params, list) or len(params) > 100:
            raise AdapterError("params must be a list of at most 100 values")
        for value in params:
            if not isinstance(value, (str, int, float, bool, type(None))):
                raise AdapterError("query params must be scalar")
            if isinstance(value, float) and not math.isfinite(value):
                raise AdapterError("query params must be finite")
            if isinstance(value, str) and len(value) > 100_000:
                raise AdapterError("query param too large")
        resolved = self.db_path.resolve()
        if not resolved.is_file():
            raise AdapterError("data source database does not exist")
        # Quote the path as a URI pathname: '?'/'#' in a filename must not
        # become URI parameters (e.g. mode=rwc) chosen by the path itself.
        uri = "file:" + urllib.request.pathname2url(str(resolved)) + "?mode=ro"
        deadline = time.monotonic() + self.timeout_seconds
        conn = sqlite3.connect(uri, uri=True, timeout=min(5.0, self.timeout_seconds))
        conn.row_factory = sqlite3.Row
        def authorizer(action: int, *_args: Any) -> int:
            allowed = {
                sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ,
                sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE,
            }
            return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY
        conn.set_authorizer(authorizer)
        conn.set_progress_handler(
            lambda: 1 if time.monotonic() > deadline else 0, 1000
        )
        try:
            rows = conn.execute(sql, params).fetchmany(self.max_rows + 1)
        except sqlite3.Error as exc:
            raise AdapterError(scrub_text(f"data source query failed: {exc}")) from exc
        finally:
            conn.close()
        truncated = len(rows) > self.max_rows
        out_rows = []
        for row in rows[: self.max_rows]:
            item = {}
            for key in row.keys():
                value = row[key]
                item[key] = value.hex() if isinstance(value, bytes) else value
            out_rows.append(item)
        return {"query": name, "rows": redact(out_rows), "truncated": truncated}

@dataclass
class HumanTask:
    id: str
    title: str
    assignee: str
    assignee_kind: str  # human | team | company
    status: str = "assigned"  # assigned|accepted|rejected|completed|escalated|expired
    instructions: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=utcnow)
    due_at: datetime | None = None
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "assignee": self.assignee,
            "assignee_kind": self.assignee_kind,
            "status": self.status,
            "instructions": self.instructions,
            "evidence": self.evidence,
            "created_at": self.created_at.isoformat(),
            "due_at": self.due_at.isoformat() if self.due_at else None,
            "history": self.history,
        }

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "HumanTask":
        def parse(value: Any) -> datetime | None:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None

        return cls(
            id=data["id"],
            title=data["title"],
            assignee=data["assignee"],
            assignee_kind=data.get("assignee_kind", "human"),
            status=data.get("status", "assigned"),
            instructions=data.get("instructions", ""),
            evidence=list(data.get("evidence", [])),
            created_at=parse(data.get("created_at")) or utcnow(),
            due_at=parse(data.get("due_at")),
            history=list(data.get("history", [])),
        )


class HumanTaskService:
    """Assignment/evidence tracking for humans, teams, and companies.

    State is durable when a store is supplied.  Every transition records
    who acted and what evidence was presented; completion without evidence
    is refused.
    """

    def __init__(self, store: Any | None = None, *, escalators: frozenset[str] = frozenset()) -> None:
        self.store = store
        self.escalators = frozenset(escalators)
        self._lock = threading.RLock()
        self.tasks: dict[str, HumanTask] = {}
        if store is not None:
            for record in store.load_records("human_tasks"):
                task = HumanTask.from_record(record)
                self.tasks[task.id] = task

    def _save(self, task: HumanTask) -> None:
        if self.store is not None:
            self.store.save_record("human_tasks", task.to_record())

    def _transition(self, task: HumanTask, status: str, actor: str, note: str = "") -> HumanTask:
        task.status = status
        task.history.append(
            {"status": status, "actor": actor, "note": note, "at": utcnow().isoformat()}
        )
        self._save(task)
        return task

    def assign(
        self,
        *,
        title: str,
        assignee: str,
        assignee_kind: str = "human",
        instructions: str = "",
        due_in_seconds: float | None = None,
        task_id: str | None = None,
    ) -> HumanTask:
        if assignee_kind not in {"human", "team", "company"}:
            raise ValidationError(f"unknown assignee kind: {assignee_kind}")
        if not isinstance(title, str) or not title.strip() or len(title) > 500 or not isinstance(assignee, str) or not assignee.strip() or len(assignee) > 200:
            raise ValidationError("human task requires bounded title and assignee")
        if not isinstance(instructions, str) or len(instructions) > 20_000:
            raise ValidationError("human task instructions too large")
        if due_in_seconds is not None and (isinstance(due_in_seconds, bool) or not math.isfinite(float(due_in_seconds)) or not 0 < float(due_in_seconds) <= 366 * 86400):
            raise ValidationError("due_in_seconds out of range")
        if task_id is not None and (not isinstance(task_id, str) or not task_id or len(task_id) > 200 or any(ord(c) <= 32 for c in task_id)):
            raise ValidationError("invalid human task_id")
        with self._lock:
            if task_id and task_id in self.tasks:
                existing = self.tasks[task_id]
                self._expire_if_due(existing)
                if (existing.title, existing.assignee, existing.assignee_kind, existing.instructions) != (title, assignee, assignee_kind, instructions):
                    raise AdapterError("human task_id already exists with different assignment")
                return existing
            task = HumanTask(
                id=task_id or f"htask-{uuid.uuid4().hex[:16]}",
                title=title,
                assignee=assignee,
                assignee_kind=assignee_kind,
                instructions=instructions,
                due_at=utcnow() + timedelta(seconds=due_in_seconds)
                if due_in_seconds is not None
                else None,
            )
            task.history.append(
                {"status": "assigned", "actor": "orchestrator", "note": "", "at": utcnow().isoformat()}
            )
            self.tasks[task.id] = task
            self._save(task)
            return task

    def _get(self, task_id: str) -> HumanTask:
        task = self.tasks.get(task_id)
        if task is None:
            raise AdapterError(f"unknown human task: {task_id}")
        return task

    def _check_actor(self, task: HumanTask, actor: str) -> None:
        if actor != task.assignee:
            raise AdapterError(
                f"actor {actor} is not the assignee {task.assignee} of {task.id}"
            )

    def _expire_if_due(self, task: HumanTask) -> bool:
        if task.due_at is not None and utcnow() > task.due_at and task.status in {"assigned", "accepted", "escalated"}:
            self._transition(task, "expired", "system", "deadline passed")
            return True
        return False

    def _live_task(self, task_id: str) -> HumanTask:
        task = self._get(task_id)
        self._expire_if_due(task)
        return task

    def accept(self, task_id: str, *, actor: str) -> HumanTask:
        with self._lock:
            task = self._live_task(task_id)
            self._check_actor(task, actor)
            if task.status not in {"assigned", "escalated"}:
                raise AdapterError(f"cannot accept task in state {task.status}")
            return self._transition(task, "accepted", actor)

    def reject(self, task_id: str, *, actor: str, reason: str) -> HumanTask:
        with self._lock:
            task = self._live_task(task_id)
            self._check_actor(task, actor)
            if task.status not in {"assigned", "accepted", "escalated"}:
                raise AdapterError(f"cannot reject task in state {task.status}")
            if not reason.strip():
                raise AdapterError("rejection requires a reason")
            return self._transition(task, "rejected", actor, reason)

    def complete(
        self, task_id: str, *, actor: str, evidence: dict[str, Any]
    ) -> HumanTask:
        with self._lock:
            task = self._live_task(task_id)
            self._check_actor(task, actor)
            if task.status not in {"assigned", "accepted", "escalated"}:
                raise AdapterError(f"cannot complete task in state {task.status}")
            if not isinstance(evidence, dict) or len(evidence) > 50 or len(json.dumps(evidence, default=str)) > 100_000 or not evidence or not any(str(v).strip() for v in evidence.values()):
                raise AdapterError("completion requires evidence")
            task.evidence.append(redact(evidence))
            return self._transition(task, "completed", actor)

    def complete_signed(
        self, task_id: str, *, keyring: Any, envelope: dict[str, Any]
    ) -> HumanTask:
        """Complete only with the assignee's signed evidence envelope."""
        task = self._get(task_id)
        payload = keyring.verify(
            envelope,
            purpose="human_task_complete",
            expected_signer_id=task.assignee,
        )
        if payload.get("human_task_id") != task_id:
            raise AdapterError("signed completion is for a different task")
        return self.complete(
            task_id, actor=task.assignee, evidence=dict(payload.get("evidence", {}))
        )

    def escalate(self, task_id: str, *, actor: str, reason: str) -> HumanTask:
        with self._lock:
            task = self._live_task(task_id)
            if actor != task.assignee and actor not in self.escalators:
                raise AdapterError("actor is not authorised to escalate this task")
            if task.status not in {"assigned", "accepted"}:
                raise AdapterError(f"cannot escalate task in state {task.status}")
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
                raise AdapterError("escalation requires a bounded reason")
            return self._transition(task, "escalated", actor, scrub_text(reason)[:2000])

    def check(self, task_id: str) -> HumanTask:
        with self._lock:
            return self._live_task(task_id)


class HumanTaskAdapter(Adapter):
    """One operation of a human/team/company component, via the gateway.

    Operations: ``assign_task``, ``accept_task``, ``reject_task``,
    ``complete_task``, ``escalate_task``, ``check_task``.  Register one
    adapter per operation on the same component.
    """

    OPERATIONS = frozenset(
        {"assign_task", "accept_task", "reject_task", "complete_task", "escalate_task", "check_task"}
    )

    def __init__(
        self, spec: AdapterSpec, service: HumanTaskService, *,
        trusted_actor: str | None = None,
    ) -> None:
        if spec.operation_id not in self.OPERATIONS:
            raise ValidationError(f"unknown human operation: {spec.operation_id}")
        self.spec = spec
        self.service = service
        # Fixed at registration (the component identity by default).
        # Through the gateway the authenticated actor is authoritative;
        # an "actor" argument must never become authority.
        self.trusted_actor = trusted_actor or spec.component_id
        if not self.trusted_actor.strip():
            raise ValidationError("trusted_actor is required")

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        op = self.spec.operation_id
        gateway_actor = current_gateway_actor()
        if op == "assign_task":
            # Assignee is task data chosen by the (gateway-authorised)
            # assigner, not authority.  The assignee gains no power from
            # being named; acting on the task later requires that same
            # authenticated identity (below).
            assignee = arguments.get("assignee", self.trusted_actor)
            if not isinstance(assignee, str) or not assignee.strip() or len(assignee) > 200:
                raise AdapterError("assignee must be a bounded identity string")
            assignee_kind = arguments.get(
                "assignee_kind",
                self.spec.kind if self.spec.kind in {"human", "team", "company"} else "human",
            )
            if assignee_kind not in {"human", "team", "company"}:
                raise AdapterError("assignee_kind must be human, team, or company")
            task = self.service.assign(
                title=str(arguments.get("title", "")),
                assignee=assignee.strip(),
                assignee_kind=str(assignee_kind),
                instructions=str(arguments.get("instructions", "")),
                due_in_seconds=arguments.get("due_in_seconds"),
                task_id=arguments.get("task_id"),
            )
            return {"status": "pending", "human_task_id": task.id, "task_status": task.status}
        task_id = str(arguments.get("human_task_id", ""))
        if op == "check_task":
            actor = self.trusted_actor
        elif gateway_actor is not None:
            # Through the gateway, only an authenticated human/team/
            # company/user identity may act as the assignee.  An agent/
            # operator goal naming an actor in arguments is impersonation
            # and is refused; the service sets the orchestrator actor to
            # the signed-in assignee for legitimate actions.
            if gateway_actor.kind not in {"human", "team", "company", "user"}:
                raise AdapterError(
                    "human task action requires the authenticated assignee; "
                    "agent/operator actors cannot impersonate them"
                )
            actor = gateway_actor.id
            if "actor" in arguments and str(arguments["actor"]) != actor:
                raise AdapterError("actor argument does not match authenticated actor")
        else:
            # Direct local call by trusted code (not via gateway): the
            # adapter's fixed trusted actor is the only authority.
            if "actor" in arguments and str(arguments["actor"]) != self.trusted_actor:
                raise AdapterError("actor override refused; actor is fixed by the adapter spec")
            actor = self.trusted_actor
        if op == "accept_task":
            task = self.service.accept(task_id, actor=actor)
        elif op == "reject_task":
            task = self.service.reject(task_id, actor=actor, reason=str(arguments.get("reason", "")))
        elif op == "complete_task":
            task = self.service.complete(
                task_id, actor=actor, evidence=dict(arguments.get("evidence", {}))
            )
        elif op == "escalate_task":
            task = self.service.escalate(task_id, actor=actor, reason=str(arguments.get("reason", "")))
        else:  # check_task
            task = self.service.check(task_id)
        return {
            "human_task_id": task.id,
            "task_status": task.status,
            "status": task.status,
            "evidence": task.evidence,
            "assignee": task.assignee,
        }


@dataclass
class CapabilityHealth:
    component_id: str
    operation_id: str
    successes: int = 0
    failures: int = 0
    latency_ms_ema: float = 0.0
    last_error: str = ""
    updated_at: str = ""

    @property
    def id(self) -> str:
        return f"{self.component_id}:{self.operation_id}"

    @property
    def observed_quality(self) -> float:
        total = self.successes + self.failures
        return self.successes / total if total else 1.0

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "component_id": self.component_id,
            "operation_id": self.operation_id,
            "successes": self.successes,
            "failures": self.failures,
            "latency_ms_ema": self.latency_ms_ema,
            "last_error": self.last_error,
            "updated_at": self.updated_at,
        }


class AdapterCatalog:
    """Registers adapters into the registry + gateway and indexes discovery.

    Registration is explicit trusted-local bootstrap: the component walks
    every lifecycle gate in order.  Inbox manifests never reach this class;
    they still require the governed inbox pipeline plus a separately
    trusted adapter binding.
    """

    def __init__(
        self,
        registry: CapabilityRegistry,
        gateway: ToolGateway,
        *,
        store: Any | None = None,
    ) -> None:
        self.registry = registry
        self.gateway = gateway
        self.store = store
        self._lock = threading.RLock()
        self.adapters: dict[str, Adapter] = {}
        self.specs: dict[str, AdapterSpec] = {}
        self._by_tag: dict[str, set[str]] = {}
        self.health: dict[str, CapabilityHealth] = {}
        if store is not None:
            for record in store.load_records("capability_health"):
                entry = CapabilityHealth(
                    component_id=record["component_id"],
                    operation_id=record["operation_id"],
                    successes=int(record.get("successes", 0)),
                    failures=int(record.get("failures", 0)),
                    latency_ms_ema=float(record.get("latency_ms_ema", 0.0)),
                    last_error=str(record.get("last_error", "")),
                    updated_at=str(record.get("updated_at", "")),
                )
                self.health[entry.id] = entry

    def register(self, adapter: Adapter, *, bootstrap_actor: str = "local-bootstrap") -> AdapterSpec:
        spec = adapter.spec
        with self._lock:
            if spec.operation_key in self.adapters:
                raise ValidationError(
                    f"adapter already registered: {spec.operation_key}; "
                    "re-registration cannot replace its handler or spec"
                )
            component = self.registry.get(spec.component_id, spec.version)
            operation = Operation(
                id=spec.operation_id, component_id=spec.component_id,
                name=spec.name, side_effect=spec.side_effect,
                required_scopes=spec.required_scopes,
                approval_required=spec.approval_required,
                reversible=spec.reversible,
                resource_template=spec.resource_template,
                effect_class=spec.effect_class,
                outcome_probe=spec.outcome_probe,
                input_schema=spec.input_schema,
                output_schema=spec.output_schema,
                compensation_operation=spec.compensation_operation,
                latency_class=spec.latency_class,
                evidence_type=spec.evidence_type,
                safety_envelope=dict(spec.safety_envelope or {}),
            )
            created = component is None
            if created:
                component = Component(
                    id=spec.component_id, kind=ComponentKind(spec.kind),
                    name=spec.name, version=spec.version,
                    description=spec.description, operations=(operation,),
                    source_ref="adapter-sdk",
                )
                self.registry.register(component)
            else:
                if component.kind is not ComponentKind(spec.kind):
                    raise ValidationError("adapter kind does not match registered component")
                existing_op = component.operation(spec.operation_id)
                if existing_op is not None:
                    # Rebinding after reopen is allowed only for the exact
                    # governed operation.  In particular a re-register may
                    # not downgrade side effect/approval/scopes/reversibility.
                    if (
                        existing_op.side_effect is not spec.side_effect
                        or existing_op.required_scopes != spec.required_scopes
                        or existing_op.approval_required != spec.approval_required
                        or existing_op.reversible != spec.reversible
                    ):
                        raise ValidationError(
                            "adapter spec conflicts with the registered operation; "
                            "security fields cannot be changed by re-registration"
                        )
                elif component.state is LifecycleState.ENABLED:
                    component.operations = (*component.operations, operation)
                    if self.registry.store is not None:
                        self.registry.store.save_component(component)
                else:
                    raise ValidationError(
                        "cannot add an operation to a non-enabled component"
                    )
                if component.state is not LifecycleState.ENABLED:
                    # Never promote a pre-existing (e.g. quarantined/inbox)
                    # component through adapter registration.
                    raise ValidationError(
                        f"component {spec.component_id} is {component.state.value}, "
                        "not ENABLED; adapter registration does not promote it"
                    )
            if created:
                self.registry.promote_to_enabled(
                    component.id, actor=bootstrap_actor, version=component.version
                )
            self.gateway.register_handler(spec.operation_key, adapter.execute)
            self.adapters[spec.operation_key] = adapter
            self.specs[spec.operation_key] = spec
            self._by_tag.setdefault(spec.discovery_tag, set()).add(spec.operation_key)
            for tag in spec.tags:
                self._by_tag.setdefault(tag, set()).add(spec.operation_key)
            return spec

    def record_outcome(
        self, operation_key: str, *, success: bool, latency_ms: float, error: str = ""
    ) -> CapabilityHealth:
        """Failure/success feedback.  It only re-ranks selection; it can
        never widen policy, delegation, or approval."""
        component_id, _, operation_id = operation_key.partition(":")
        with self._lock:
            entry = self.health.get(operation_key)
            if entry is None:
                entry = CapabilityHealth(component_id=component_id, operation_id=operation_id)
                self.health[operation_key] = entry
            if success:
                entry.successes += 1
            else:
                entry.failures += 1
                entry.last_error = scrub_text(error)[:300]
            entry.latency_ms_ema = (
                latency_ms
                if entry.latency_ms_ema == 0
                else 0.7 * entry.latency_ms_ema + 0.3 * latency_ms
            )
            entry.updated_at = utcnow().isoformat()
            if self.store is not None:
                self.store.save_record("capability_health", entry.to_record())
            return entry

    def score(self, spec: AdapterSpec) -> float:
        entry = self.health.get(spec.operation_key)
        observed = entry.observed_quality if entry else 1.0
        latency_penalty = min((entry.latency_ms_ema if entry else 0.0) / 1000.0, 0.5)
        usage = (entry.successes + entry.failures) if entry else 0
        return (
            0.55 * spec.quality
            + 0.45 * observed
            - 0.05 * min(spec.cost_units, 10.0)
            - latency_penalty
            - 0.01 * min(usage, 20)  # spread load across the shortlist pool
        )

    def select(
        self,
        capability: str,
        *,
        kinds: frozenset[str] | None = None,
        max_cost: float | None = None,
        min_quality: float = 0.0,
        exclude: frozenset[str] = frozenset(),
        shortlist: int = 5,
    ) -> list[AdapterSpec]:
        """Discovery returns a small allowed shortlist, never the registry."""
        if isinstance(shortlist, bool) or not 1 <= shortlist <= 50:
            raise ValidationError("shortlist out of range")
        if max_cost is not None and (not math.isfinite(max_cost) or max_cost < 0):
            raise ValidationError("max_cost must be finite and non-negative")
        if not math.isfinite(min_quality) or not 0 <= min_quality <= 1:
            raise ValidationError("min_quality out of range")
        with self._lock:
            keys = self._by_tag.get(capability, set())
            candidates = []
            for key in keys:
                if key in exclude:
                    continue
                spec = self.specs[key]
                component = self.registry.get(spec.component_id, spec.version)
                if component is None or component.state is not LifecycleState.ENABLED:
                    continue
                if kinds is not None and spec.kind not in kinds:
                    continue
                if max_cost is not None and spec.cost_units > max_cost:
                    continue
                entry = self.health.get(key)
                effective_quality = spec.quality * (entry.observed_quality if entry else 1.0)
                if effective_quality < min_quality:
                    continue
                candidates.append(spec)
            candidates.sort(key=self.score, reverse=True)
            return candidates[:shortlist]

    def counts(self) -> dict[str, Any]:
        by_kind: dict[str, int] = {}
        for spec in self.specs.values():
            by_kind[spec.kind] = by_kind.get(spec.kind, 0) + 1
        return {
            "adapter_operations": len(self.specs),
            "adapter_operations_by_kind": dict(sorted(by_kind.items())),
            "discovery_tags": len(self._by_tag),
        }
